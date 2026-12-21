"""Linux supervisor for the NEAR AI bridge.

Run as: python3 -I launcher-linux.py 4<local-bearer-digest 5<secret-pipe
Fd 4 carries the 64-hex local bearer digest. Fd 5 must be an anonymous pipe carrying the NEAR AI key.
Each bridge also gets fd 6, an anonymous pipe: after that bridge passes the challenge the supervisor writes
one byte b'1' and closes it; otherwise it closes it with nothing written. The bridge serves only after that byte.
The key never appears in arguments or the environment. Prints "ready" only after the bridge proves
it holds the digest through a random HMAC challenge.
"""
import base64, fcntl, hashlib, hmac, os, secrets, signal, socket, stat, subprocess, sys, time

HERE = os.path.dirname(os.path.realpath(__file__))
NODE = '/usr/local/bin/node'
PORT = 28142
ENV = {'PATH': '/usr/bin:/bin', 'NO_PROXY': '127.0.0.1,localhost'}
RESTARTS = 5
STOP_GRACE = 10
child = None
stop_at = None


def read_fd(fd, pipe_only):
    # S_ISFIFO alone also accepts a named FIFO, so require an anonymous pipe.
    if pipe_only and (not stat.S_ISFIFO(os.fstat(fd).st_mode) or not os.readlink(f'/proc/self/fd/{fd}').startswith('pipe:[')):
        raise SystemExit(1)
    data = b''
    while chunk := os.read(fd, 4096):
        data += chunk
        if len(data) > 4096:
            raise SystemExit(1)
    os.close(fd)
    return data.strip()


def install(fd, data):
    r, w = os.pipe()
    os.write(w, data)
    os.close(w)
    # The new pipe may already have landed on the target descriptor.
    if r != fd:
        os.dup2(r, fd)
        os.close(r)


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode()


def proven(digest):
    challenge = b64url(secrets.token_bytes(32))
    expected = b64url(hmac.new(bytes.fromhex(digest.decode()), challenge.encode(), hashlib.sha256).digest())
    deadline = time.monotonic() + 210  # covers the catalog fetch and the 120 s proof window after it
    try:
        with socket.create_connection(('127.0.0.1', PORT), timeout=5) as conn:
            conn.sendall(f'GET /v1/models HTTP/1.1\r\nHost: 127.0.0.1:{PORT}\r\n'
                         f'x-ocx-nearai-challenge: {challenge}\r\nConnection: close\r\n\r\n'.encode())
            # Short reads so a stop request or the deadline ends a half-open challenge.
            conn.settimeout(0.5)
            raw = b''
            while True:
                if stop_at is not None or child.poll() is not None or time.monotonic() > deadline:
                    return False
                try:
                    chunk = conn.recv(4096)
                except socket.timeout:
                    continue
                if not chunk:
                    break
                raw += chunk
                if len(raw) > 65536:
                    return False
    except OSError:
        return False
    lines = raw.split(b'\r\n\r\n', 1)[0].decode('latin-1').split('\r\n')
    if lines[0].split(' ')[1:2] != ['403']:
        return False
    head = lines[1:]
    proofs = [h.split(':', 1)[1].strip() for h in head if h.lower().startswith('x-ocx-nearai-proof:')]
    return len(proofs) == 1 and hmac.compare_digest(proofs[0], expected)


def stop(signum, frame):
    global stop_at
    if stop_at is None:
        stop_at = time.monotonic() + STOP_GRACE
        if child is not None and child.poll() is None:
            child.terminate()


def reap():
    # Reap only our child; escalate to SIGKILL if it outlives the grace period after a stop request.
    while True:
        try:
            return child.wait(timeout=0.5)
        except subprocess.TimeoutExpired:
            if stop_at is not None and time.monotonic() > stop_at:
                child.kill()


def main():
    global child
    if os.getuid() == 0 or os.geteuid() == 0 or not sys.flags.isolated:
        return 1
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    digest = read_fd(4, False)
    if len(digest) != 64 or any(c not in b'0123456789abcdef' for c in digest):
        return 1
    secret = read_fd(5, True)
    if not 24 <= len(secret) <= 256:
        return 1
    # Bound once and kept across bridge restarts, so no other process can take the port.
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    # Allows rebinding over TIME_WAIT connections; Linux still refuses a second live listener.
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(('127.0.0.1', PORT))
    sock.listen()
    listener = sock.detach()
    if listener != 3:
        os.dup2(listener, 3)
        os.close(listener)
    released = False
    for _ in range(RESTARTS):
        auth = None
        try:
            install(4, digest + b'\n')
            install(5, secret)
            auth_r, auth_w = os.pipe()
            # Keep the write end away from fd 6 and out of the child before placing the read end.
            auth = fcntl.fcntl(auth_w, fcntl.F_DUPFD_CLOEXEC, 10)
            os.close(auth_w)
            if auth_r != 6:
                os.dup2(auth_r, 6)
                os.close(auth_r)
            child = subprocess.Popen([NODE, os.path.join(HERE, 'bridge.mjs')], env=ENV, cwd=HERE, pass_fds=(3, 4, 5, 6),
                                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except OSError:
            # Setup failed: drop partial descriptors; after ready, keep fd 3 via the unavailable path.
            for fd in (4, 5, 6) + (() if auth is None else (auth,)):
                try:
                    os.close(fd)
                except OSError:
                    pass
            if not released:
                return 1
            break
        os.close(4)
        os.close(5)
        os.close(6)
        authorized = False
        if stop_at is None and proven(digest):
            try:
                authorized = os.write(auth, b'1') == 1
            except OSError:
                pass
        os.close(auth)
        if stop_at is not None or not authorized:
            child.kill()
            child.wait()
            if stop_at is not None:
                return 0
            if not released:
                return 1
            break
        if not released:
            try:
                print('ready', flush=True)
            except OSError:
                child.kill()
                child.wait()
                return 1
            released = True
        # A crash keeps fd 3 bound; queued connections wait for the next verified bridge.
        reap()
        if stop_at is not None:
            return 0
    # Terminal failure after ready: keep fd 3 reserved with no serving bridge until told to stop.
    try:
        print('unavailable', flush=True)
    except OSError:
        # A closed stdout must not release fd 3 or fail the final flush at exit.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
    while stop_at is None:
        time.sleep(0.2)
    return 1


if __name__ == '__main__':
    sys.exit(main())
