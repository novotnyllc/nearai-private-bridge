"""macOS launchd controller for the private NEAR AI bridge guest.

Run by launchd as /usr/bin/python3 -I -B controller.py with RunAtLoad and one socket named Bridge on
127.0.0.1:28142. The socket is taken from launchd once, validated, and kept for the life of the process.
Each guest is a fresh disposable container from the pinned local image. Keys pass only on serve.py stdin.
"""
import ctypes, errno, json, os, pwd, re, resource, selectors, signal, socket, stat, subprocess, sys, tempfile, threading, time, uuid

DARWIN = sys.platform == 'darwin'
HERE = os.path.dirname(os.path.realpath(__file__))
CONTAINER = '/usr/local/bin/container'
PORT = 28142
HOME = pwd.getpwuid(os.getuid()).pw_dir
CACHE_DIR = os.path.join(HOME, 'Library/Caches/nearai-private-bridge')
CACHE = os.path.join(CACHE_DIR, 'models.clean.enc')
READY_FILE = os.path.join(HERE, 'ready')
STAGE_FILE = os.path.join(HERE, 'boot-stage')
OWNED = os.path.join(HERE, 'guests')  # one record per guest this controller started
NAME_RE = re.compile(r'nearai-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}')
MAX_BLOB = 256 * 1024
READY_WAIT = 300
RUN_WAIT = 120
EGRESS_WAIT = 180
# A delayed detached launch with no controller must exit even if it missed reconciliation.
START_GUARD = ('until test -f /run/nearai-ready; do (( SECONDS < $1 )) || exit 1; '
               'sleep 1; done; exec sleep infinity')
DRAIN = 15  # SIGTERM grace for active relays before verified teardown
HEADER_WAIT = 10  # bridge.mjs headersTimeout
# Allow for first-byte admission, guest headers and the status client's challenge.
CHAT_MAX = HEADER_WAIT + HEADER_WAIT + 175
RELAY_MAX = HEADER_WAIT + 5 + 600
TAG = 'nearai-private-bridge:v0.3.0'
ENV = {'PATH': '/usr/bin:/bin', 'HOME': HOME, 'TMPDIR': '/tmp'}
CAPS = ['NET_ADMIN', 'SETUID', 'SETGID', 'SETPCAP', 'CHOWN', 'FOWNER', 'DAC_OVERRIDE', 'KILL', 'SYS_PTRACE']
KEY_RE = re.compile(r'[A-Za-z0-9_.=-]{24,256}')
B64_RE = re.compile(r'[A-Za-z0-9+/]+={0,2}')
stopping = threading.Event()


def log(msg):
    print(msg, file=sys.stderr, flush=True)  # fixed messages only, never keys or blobs


def launchd_socket():
    lib = ctypes.CDLL('/usr/lib/libSystem.B.dylib')
    lib.launch_activate_socket.argtypes = [ctypes.c_char_p, ctypes.POINTER(ctypes.POINTER(ctypes.c_int)), ctypes.POINTER(ctypes.c_size_t)]
    fds, cnt = ctypes.POINTER(ctypes.c_int)(), ctypes.c_size_t()
    rc = lib.launch_activate_socket(b'Bridge', ctypes.byref(fds), ctypes.byref(cnt))
    if rc != 0:
        raise SystemExit(f'launchd activate errno {int(rc)}')
    if cnt.value != 1:
        raise SystemExit(f'launchd socket count {int(cnt.value)}')
    fd = fds[0]
    lib.free(fds)
    try:
        s = socket.socket(fileno=fd)
    except OSError as e:
        raise SystemExit(f'listener descriptor errno {e.errno}')
    return validate_listener(s)


def validate_listener(s):
    if s.family != socket.AF_INET:
        raise SystemExit('listener family')
    if s.type != socket.SOCK_STREAM:
        raise SystemExit('listener type')
    if s.getsockname() != ('127.0.0.1', PORT):
        raise SystemExit('listener address')
    try:
        listening = s.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN)  # nonzero flag when listening
    except OSError as e:
        if not (DARWIN and e.errno == errno.ENOPROTOOPT):
            raise SystemExit(f'listener getsockopt errno {e.errno}')
        try:  # Darwin cannot read SO_ACCEPTCONN: listen on the same launchd-bound descriptor, never bind
            s.listen()
        except OSError as e2:
            raise SystemExit(f'listener listen errno {e2.errno}')
        listening = 1
    if not listening:
        raise SystemExit('listener not listening')
    try:
        s.setblocking(True)  # launchd may hand over a nonblocking socket; accept must block
    except OSError as e:
        raise SystemExit(f'listener setblocking errno {e.errno}')
    return s


def read_sibling(name, pattern):
    try:
        with open(os.path.join(HERE, name)) as f:
            value = f.read(256).strip()
    except OSError as e:
        raise SystemExit(f'{name} unreadable errno {e.errno}')
    if not re.fullmatch(pattern, value):
        raise SystemExit(f'{name} malformed')
    return value


LOGIN_KEY = None  # set by main() only under --login-key; None means query launchctl on every boot


def near_key():
    # One attempt per boot; a missing key fails the boot and the outer loop paces the next try.
    if LOGIN_KEY:
        return LOGIN_KEY
    try:
        key = subprocess.run(['/bin/launchctl', 'getenv', 'NEARAI_API_KEY'], env={}, stdin=subprocess.DEVNULL,
                             capture_output=True, text=True, timeout=10).stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        key = ''
    if not KEY_RE.fullmatch(key):
        raise RuntimeError('key unavailable')
    return key


def blob_ok(b):
    return 0 < len(b) <= MAX_BLOB and B64_RE.fullmatch(b) is not None


def take_cache():
    try:
        d = os.lstat(CACHE_DIR)
    except OSError:
        return ''
    if not stat.S_ISDIR(d.st_mode) or d.st_uid != os.getuid() or stat.S_IMODE(d.st_mode) != 0o700:
        return ''
    try:
        f = os.lstat(CACHE)
        if not (stat.S_ISREG(f.st_mode) and f.st_uid == os.getuid() and stat.S_IMODE(f.st_mode) == 0o600
                and f.st_size <= MAX_BLOB + 1):
            return ''
        fd = os.open(CACHE, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd) as fh:
            b = fh.read(MAX_BLOB + 2).strip()
        return b if blob_ok(b) else ''
    except (OSError, UnicodeError):
        return ''
    finally:
        # Only a drained, clean shutdown publishes a new snapshot. Never consume it twice.
        try:
            os.unlink(CACHE)
        except (FileNotFoundError, IsADirectoryError):
            pass


def save_cache(b):
    if not blob_ok(b):
        return
    tmp = None
    try:
        os.makedirs(CACHE_DIR, mode=0o700, exist_ok=True)
        d = os.lstat(CACHE_DIR)
        if not stat.S_ISDIR(d.st_mode) or d.st_uid != os.getuid() or stat.S_IMODE(d.st_mode) != 0o700:
            return log('cache dir rejected')
        fd, tmp = tempfile.mkstemp(dir=CACHE_DIR, prefix='.models.enc.')
        with os.fdopen(fd, 'w') as fh:
            fh.write(b + '\n')
        os.chmod(tmp, 0o600)
        os.replace(tmp, CACHE)
    except OSError:
        log('cache save failed')
        if tmp:
            try:
                os.unlink(tmp)
            except OSError:
                pass


def write_file(path, text):
    fd, tmp = tempfile.mkstemp(dir=HERE, prefix='.tmp.')
    with os.fdopen(fd, 'w') as fh:
        fh.write(text + '\n')
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def clear_ready(name=None):
    try:
        if name is not None:
            with open(READY_FILE) as fh:
                if fh.read().split()[:1] != [name]:
                    return
        os.unlink(READY_FILE)
    except OSError:
        pass


def ctl(args, timeout, cancel=False):
    # Bounded wait; boot calls pass cancel=True so SIGTERM ends them within a second. Teardown calls keep running.
    p = subprocess.Popen([CONTAINER] + args, env=ENV, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                         stderr=subprocess.DEVNULL, text=True, close_fds=True)
    end = time.monotonic() + timeout
    while True:
        try:
            out, _ = p.communicate(timeout=1)
            break
        except subprocess.TimeoutExpired:
            if (cancel and stopping.is_set()) or time.monotonic() >= end:
                p.kill()
                p.communicate()
                if cancel and stopping.is_set():
                    raise RuntimeError('stopping')
                raise
    return subprocess.CompletedProcess(args, p.returncode, out)


def ensure_system():
    st = ctl(['system', 'status'], 30, cancel=True)
    if st.returncode != 0 or 'running' not in st.stdout.lower():
        if ctl(['system', 'start', '--disable-kernel-install'], 120, cancel=True).returncode != 0:
            raise RuntimeError('container system')


def inspect(args, timeout=30):
    r = ctl(args, timeout)
    try:
        j = json.loads(r.stdout) if r.returncode == 0 else None
    except ValueError:
        j = None
    return j[0] if isinstance(j, list) and j and isinstance(j[0], dict) else {}


def record(name, image):
    os.makedirs(OWNED, mode=0o700, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=OWNED, prefix='.tmp.')
    with os.fdopen(fd, 'w') as fh:
        fh.write(image + '\n')
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, os.path.join(OWNED, name))
    directory = os.open(OWNED, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def unrecord(name):
    try:
        os.unlink(os.path.join(OWNED, name))
    except OSError:
        pass


def absent(name):
    # Confirmed only by a successful full listing without the exact id; any error keeps the record.
    try:
        r = ctl(['list', '--all', '--quiet'], 5)
    except subprocess.TimeoutExpired:
        return False
    return r.returncode == 0 and name not in r.stdout.split()


def owned_guest(name, image, g=None):
    if g is None:
        g = inspect(['inspect', name], 5)
    cfg = g.get('configuration', {})
    env = cfg.get('initProcess', {}).get('environment', [])
    return (name in (g.get('id'), cfg.get('id')) and cfg.get('image', {}).get('descriptor', {}).get('digest') == image
            and isinstance(env, list) and 'RUN_MARKER=' + name in env)


def cleanup(name, image):
    if owned_guest(name, image):
        try:
            stopped = ctl(['stop', name], 10).returncode == 0
        except subprocess.TimeoutExpired:
            stopped = False
        if not stopped and owned_guest(name, image):
            ctl(['kill', name], 5)
        if absent(name):
            unrecord(name)
    elif absent(name) and time.time() - os.stat(os.path.join(OWNED, name)).st_mtime >= RUN_WAIT:
        unrecord(name)


def reap(*keep):
    # Stop only guests this controller recorded, after rechecking name, image and run marker.
    for name in (os.listdir(OWNED) if os.path.isdir(OWNED) else []):
        if stopping.is_set():
            break
        if name in keep or not NAME_RE.fullmatch(name):
            continue
        try:
            with open(os.path.join(OWNED, name)) as fh:
                image = fh.read().strip()
            cleanup(name, image)
        except (OSError, subprocess.TimeoutExpired):
            log('orphan reap failed')


class Guest:
    def __init__(self, image):
        self.image, self.name, self.serve = image, 'nearai-' + str(uuid.uuid4()), None
        self.ready, self.active, self.lock = False, 0, threading.Lock()
        self.recorded = False
        self.chats = self.reads = None

    def start(self, bearer_sha, key):
        # The local tag must resolve to the pinned digest before run, which could otherwise fetch it.
        if inspect(['image', 'inspect', TAG]).get('configuration', {}).get('descriptor', {}).get('digest') != self.image:
            raise RuntimeError('image digest')
        caps = sum((['--cap-add', 'CAP_' + c] for c in CAPS), [])
        record(self.name, self.image)  # durable intent even if run succeeds but its reply is lost
        self.recorded = True
        run = ctl(['run', '--rm', '--init', '-d', '--platform', 'linux/arm64', '--name', self.name, '--cap-drop', 'ALL'] + caps
                  + ['-e', 'RUN_MARKER=' + self.name, TAG, '/bin/bash', '-c', START_GUARD, 'boot',
                     str(RUN_WAIT + 30 + EGRESS_WAIT + READY_WAIT)], RUN_WAIT, cancel=True)
        if run.returncode != 0:
            raise RuntimeError('guest run')
        g = inspect(['inspect', self.name])
        cfg = g.get('configuration', {})
        if (not owned_guest(self.name, self.image, g)
                or any(cfg.get(k) for k in ('publishedPorts', 'publishedSockets', 'mounts'))):
            raise RuntimeError('guest inspect')
        eg = ctl(['exec', self.name, '/bin/bash', '/opt/near/egress.sh'], EGRESS_WAIT, cancel=True)
        if eg.returncode != 0 or 'EGRESS_OK' not in eg.stdout.split():
            raise RuntimeError('egress proof')
        end = time.monotonic() + READY_WAIT
        self.serve = subprocess.Popen([CONTAINER, 'exec', '-i', self.name, '/usr/bin/python3', '-I', '/opt/near/serve.py'],
                                      env=ENV, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                      close_fds=True, bufsize=0)
        slots = self.handoff(bearer_sha, key, end)
        # Match guest memory admission, including one waiting wave, within host resources.
        self.chats = threading.BoundedSemaphore(2 * slots)
        self.reads = threading.BoundedSemaphore(slots + 1)  # observers plus discovery
        if stopping.is_set() or time.monotonic() >= end:
            raise RuntimeError('serve ready')
        self.ready = True

    def handoff(self, bearer_sha, key, end):
        def remaining():
            left = end - time.monotonic()
            if stopping.is_set() or left <= 0:
                raise RuntimeError('serve ready')
            return min(left, 0.2)

        with self.serve.stdin as stream, selectors.DefaultSelector() as watch:
            data = memoryview(f'{bearer_sha}\n{key}\n{take_cache()}\n'.encode())
            os.set_blocking(stream.fileno(), False)
            watch.register(stream, selectors.EVENT_WRITE)
            while data:
                if watch.select(remaining()):
                    written = stream.write(data)
                    if written:
                        data = data[written:]
        # Deliver EOF before waiting for READY. Leave any trailing route signal in the pipe.
        line = b''
        with selectors.DefaultSelector() as watch:
            watch.register(self.serve.stdout, selectors.EVENT_READ)
            while len(line) < 64 and not line.endswith(b'\n'):
                if watch.select(remaining()):
                    byte = self.serve.stdout.read(1)
                    if not byte:
                        break
                    line += byte
        ready = re.fullmatch(rb'READY ([1-9][0-9]*)\n', line)
        if not ready:
            raise RuntimeError('serve ready')
        return int(ready[1])

    def retire_observers(self):
        # Only the bridge can distinguish a status stream from a POST following a challenge.
        try:
            result = ctl(['exec', '--user', '2001:2001', self.name, '/usr/bin/touch',
                          '/run/nearai-catalog/draining'], 5, cancel=not stopping.is_set())
            return result.returncode == 0
        except (OSError, RuntimeError, subprocess.TimeoutExpired):
            return False

    def route_signal(self):
        pipe = self.serve.stdout
        with selectors.DefaultSelector() as watch:
            watch.register(pipe, selectors.EVENT_READ)
            return bool(watch.select(0)) and b'?' in pipe.read(4096)

    def route_failed(self):
        try:
            probe = ctl(['exec', self.name, '/bin/bash', '/opt/near/egress.sh', '--check'], EGRESS_WAIT, cancel=True)
        except (OSError, RuntimeError, subprocess.TimeoutExpired):
            return None
        if probe.returncode == 0:
            return False
        return True if probe.returncode == 75 else None

    def export_cache(self):
        try:
            result = ctl(['exec', '--user', '2001:2001', self.name, '/usr/bin/head', '-c',
                          str(MAX_BLOB + 2), '/run/nearai-catalog/models.enc'], 5)
            if result.returncode == 0:
                save_cache(result.stdout.strip())
        except (OSError, UnicodeError, subprocess.TimeoutExpired):
            log('catalog export failed')

    def alive(self):
        return self.serve is not None and self.serve.poll() is None

    def stop(self, drain):
        with self.lock:
            was_ready, self.ready = self.ready, False
        clear_ready(self.name)
        end = time.monotonic() + drain
        if drain and self.active and stopping.is_set() and self.alive():
            self.retire_observers()
        while self.active and time.monotonic() < end:
            time.sleep(0.2)
        if was_ready and self.active == 0 and stopping.is_set() and self.alive():
            self.export_cache()
        if self.serve is not None and self.serve.poll() is None:
            self.serve.terminate()
            try:
                self.serve.wait(5)
            except subprocess.TimeoutExpired:
                self.serve.kill()
                self.serve.wait()
        if self.serve is not None:
            self.serve.stdout.close()
        if not self.recorded:
            return
        try:
            cleanup(self.name, self.image)
        except (OSError, subprocess.TimeoutExpired):
            log('guest cleanup deferred')


def relay(conn, guest, permits, deadline=None, lane=None):
    try:
        # Pass the socket directly so client EOF reaches the guest without a blocked pump thread.
        try:
            child = subprocess.Popen([CONTAINER, 'exec', '-i', '--user', '2002:2002', guest.name, '/usr/bin/python3', '-I', '/opt/near/relay.py'],
                                     env=ENV, stdin=conn, stdout=conn, stderr=subprocess.DEVNULL, close_fds=True)
        except OSError:
            log('relay unavailable')
            return unavailable(conn)
        with child:
            try:
                child.wait(RELAY_MAX if deadline is None else max(0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                child.kill()  # Popen's context manager reaps it
    finally:
        conn.close()
        if lane is not None:
            lane.release()
        with guest.lock:
            guest.active -= 1
        permits.release()


def unavailable(conn):
    with conn:
        try:
            conn.sendall(b'HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\nX-Should-Retry: false\r\n\r\n')
            conn.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def lane_capacity():
    # Reserve a control subprocess (stdio and exec pipe), plus one socket for refusals.
    # Each launch uses a socket, /dev/null and the exec error pipe. Budget both lanes
    # plus one unclassified socket per pair while waiting for the first request byte.
    files = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
    processes = resource.getrlimit(resource.RLIMIT_NPROC)[0]
    if files == resource.RLIM_INFINITY:
        files = os.sysconf('SC_OPEN_MAX')
    files -= len(os.listdir('/dev/fd'))
    pairs = (files - 7) // (2 * 4 + 1)
    if processes != resource.RLIM_INFINITY:
        pairs = min(pairs, (processes - 2) // 2)
    return max(0, pairs)


def admit(conn, guest, permits, deadline, chat=True):
    if guest is None or stopping.is_set() or not guest.alive():
        return unavailable(conn)
    lane = guest.chats if chat else guest.reads
    with guest.lock:
        if not guest.ready or not permits.acquire(False):
            return unavailable(conn)
        if not lane.acquire(False):
            permits.release()
            return unavailable(conn)
        guest.active += 1
    try:
        threading.Thread(target=relay, args=(conn, guest, permits, deadline, lane), daemon=True).start()
    except (RuntimeError, OSError):
        with guest.lock:
            guest.active -= 1
        lane.release()
        permits.release()
        unavailable(conn)
        log('relay worker unavailable')


def accept_loop(listener, current):
    capacity = lane_capacity()
    chats, reads = threading.BoundedSemaphore(capacity), threading.BoundedSemaphore(capacity)
    # Never block accept on a permit or a slow first byte. Peek only the method initial.
    with selectors.DefaultSelector() as ready:
        ready.register(listener, selectors.EVENT_READ)
        pending = {}
        while not stopping.is_set():
            timeout = HEADER_WAIT
            if pending:
                timeout = max(0, next(iter(pending.values())) + HEADER_WAIT - time.monotonic())
            for key, _ in ready.select(timeout):
                conn = key.fileobj
                if conn is listener:
                    try:
                        conn, _ = listener.accept()
                    except OSError:
                        stopping.wait(0.1)
                        continue
                    arrived = time.monotonic()
                else:
                    ready.unregister(conn)
                    arrived = pending.pop(conn)
                try:
                    initial = conn.recv(1, socket.MSG_PEEK | socket.MSG_DONTWAIT)
                except BlockingIOError:
                    if len(pending) >= capacity:
                        unavailable(conn)
                    else:
                        pending[conn] = arrived
                        ready.register(conn, selectors.EVENT_READ)
                    continue
                except OSError:
                    initial = b''
                if not initial or time.monotonic() - arrived >= HEADER_WAIT:
                    conn.close()
                elif initial == b'P':
                    admit(conn, current[0], chats, arrived + CHAT_MAX)
                else:
                    admit(conn, current[0], reads, arrived + RELAY_MAX, chat=False)
            while pending:
                conn = next(iter(pending))
                if time.monotonic() - pending[conn] < HEADER_WAIT:
                    break
                ready.unregister(conn)
                del pending[conn]
                conn.close()
        for conn in pending:
            conn.close()


def boot(image, bearer_sha):
    g = Guest(image)
    try:
        key = near_key()
        if stopping.is_set():
            raise RuntimeError('stopping')
        ensure_system()
        g.start(bearer_sha, key)
        return g
    except BaseException:
        g.stop(0)
        raise


def try_boot(image, bearer_sha):
    try:
        g = boot(image, bearer_sha)
        try:
            os.unlink(STAGE_FILE)
        except OSError:
            pass
        return g
    except RuntimeError as e:
        stage = str(e)  # fixed stage names only
    except (OSError, subprocess.TimeoutExpired) as e:
        stage = type(e).__name__
    log(f'guest boot failed at stage: {stage}')
    try:
        write_file(STAGE_FILE, stage)
    except OSError:
        pass
    return None


def activate(g, current):
    if stopping.is_set():
        return False
    current[0] = g  # new connections go to g; in-flight ones keep their own guest
    write_file(READY_FILE, f'{g.name} {g.serve.pid}')
    log('guest ready')
    return True


def main(argv=()):
    global LOGIN_KEY
    if list(argv) not in ([], ['--login-key']):
        raise SystemExit('usage: controller.py [--login-key]')
    key = os.environ.pop('NEARAI_API_KEY', '')  # never inherited by children; used only with --login-key
    if argv and not KEY_RE.fullmatch(key):
        raise SystemExit('login key unavailable')
    LOGIN_KEY = key if argv else None
    del key
    signal.signal(signal.SIGTERM, lambda *_: stopping.set())
    signal.signal(signal.SIGINT, lambda *_: stopping.set())
    try:
        listener = launchd_socket()
        bearer_sha = read_sibling('bearer.sha256', r'[0-9a-f]{64}')
        image = read_sibling('image.id', r'sha256:[0-9a-f]{64}')
    except (SystemExit, OSError) as e:
        stage = e.code if isinstance(e, SystemExit) else f'startup errno {e.errno}'  # fixed names and numbers only
        try:
            write_file(STAGE_FILE, str(stage))
        except OSError:
            pass
        raise
    current = [None]
    threading.Thread(target=accept_loop, args=(listener, current), daemon=True).start()
    clear_ready()
    draining = {}  # old guest -> observer retirement marker written
    g = None
    while not stopping.is_set():
        for old in list(draining):
            if not old.active:
                old.stop(0)
                del draining[old]
            elif not draining[old]:
                draining[old] = old.retire_observers()
        reap(*(x.name for x in [g, *draining] if x))
        if g and not g.alive():
            current[0] = None
            g.stop(DRAIN)
            g = None
        if stopping.is_set():
            break
        if g is None:
            g = try_boot(image, bearer_sha)
            if g is None:
                stopping.wait(30)
                continue
            if not activate(g, current):
                break
            pending = False
        if pending or g.route_signal():
            failed = g.route_failed()
            pending = failed is not False
            if pending:
                replacement = try_boot(image, bearer_sha) if failed else None
                if replacement is None:
                    stopping.wait(30)
                    continue
                with g.lock:
                    g.ready = False
                old, g, pending = g, replacement, False
                draining[old] = False
                if not activate(g, current):
                    break
                if old.active:
                    draining[old] = old.retire_observers()
        stopping.wait(5)
    current[0] = None
    # All guests share the launchd shutdown window.
    threads = [threading.Thread(target=old.stop, args=(DRAIN,)) for old in draining]
    for thread in threads:
        thread.start()
    if g:
        g.stop(DRAIN)
    for thread in threads:
        thread.join()
    clear_ready()
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
