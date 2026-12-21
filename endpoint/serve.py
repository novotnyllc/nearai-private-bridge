"""Guest endpoint. Run as root: container exec -i <guest> /usr/bin/python3 -I /opt/near/serve.py
Stdin is three lines then EOF: the local bearer's SHA-256 (64 hex), the NEAR key, and a sealed catalog cache
in base64 or a blank line. Starts the signed launcher as uid 2001 with the digest on fd 4 and the key on fd 5,
both anonymous pipes, prints READY, then requests route checks while attached to the launcher. Credentials never appear in arguments, files or output.
"""
import os, re, select, signal, socket, subprocess, sys

HERE = '/opt/near'
PORT = 28142
VERIFIER, CLIENT = 2001, 2002
CACHE_DIR = '/run/nearai-catalog'
CACHE = CACHE_DIR + '/models.enc'
CACHE_MAX = 256 * 1024
B64 = re.compile(rb'^[A-Za-z0-9+/]+={0,2}$')


def refuse(code):
    sys.stderr.write(f'SERVE_REFUSE {code}\n')
    sys.stderr.flush()
    os._exit(70)


def listeners():
    found = False
    for name in ('/proc/net/tcp', '/proc/net/tcp6'):
        with open(name) as f:
            found |= any(line.split()[3] == '0A' for line in f.readlines()[1:])
    return found


def nft(text):
    return subprocess.run(['/usr/sbin/nft', '-f', '-'], input=text.encode(),
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0


def stop(child):
    child.terminate()
    try:
        child.wait(timeout=15)
    except subprocess.TimeoutExpired:
        child.kill()
        child.wait()


def relay_capacity():
    # One active request and one waiter per two maximum-sized input buffers in bridge.mjs.
    with open('/proc/meminfo') as f:
        memory = int(f.readline().split()[1]) * 1024
    with open('/sys/fs/cgroup/memory.max') as f:
        limit = f.read().strip()
    if limit != 'max':
        memory = min(memory, int(limit))
    return max(1, memory // (2 * 16 * 1024 * 1024))


def main():
    if os.getuid() != 0 or not sys.flags.isolated:
        refuse('S1')
    marker = os.environ.get('RUN_MARKER', '')
    if not marker or socket.gethostname() != marker:
        refuse('S2')
    rules = subprocess.run(['/usr/sbin/nft', 'list', 'chain', 'inet', 'egress', 'out'], stdin=subprocess.DEVNULL,
                           capture_output=True).stdout
    if b'policy drop;' not in rules or b'counter name "verifier_pinned" accept' not in rules:
        refuse('S3')
    if listeners():
        refuse('S4')
    data = sys.stdin.buffer.read(CACHE_MAX + 1024)
    if sys.stdin.buffer.read(1):
        refuse('S5')
    os.dup2(os.open(os.devnull, os.O_RDONLY), 0)
    lines = data.split(b'\n')
    if lines and lines[-1] == b'':
        lines.pop()
    if len(lines) != 3:
        refuse('S5')
    digest, key, cache = lines
    data = lines = None
    if not re.fullmatch(rb'[0-9a-f]{64}', digest) or not re.fullmatch(rb'[A-Za-z0-9_.=-]{24,256}', key):
        refuse('S6')
    if cache and (len(cache) > CACHE_MAX or not B64.match(cache)):
        refuse('S6')
    # Only the verifier and the client uids may connect to the bridge port.
    if not nft(f'table inet serve_ingress {{\n chain out {{\n type filter hook output priority -1; policy accept;\n'
               f' tcp dport {PORT} meta skuid != {{ {VERIFIER}, {CLIENT} }} drop\n }}\n}}\n'):
        refuse('S7')
    os.makedirs(CACHE_DIR, mode=0o700, exist_ok=True)
    os.chown(CACHE_DIR, VERIFIER, VERIFIER)
    os.chmod(CACHE_DIR, 0o700)
    if cache:
        fd = os.open(CACHE, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.write(fd, cache + b'\n')
        os.fchown(fd, VERIFIER, VERIFIER)
        os.close(fd)
    pipes = []
    for target, payload in ((4, digest + b'\n'), (5, key)):
        r, w = os.pipe()
        os.write(w, payload)
        os.close(w)
        if r != target:
            os.dup2(r, target)
            os.close(r)
        os.set_inheritable(target, True)
        pipes.append(target)
    key = None
    child = subprocess.Popen(['/usr/bin/python3', '-I', HERE + '/launcher-linux.py'], cwd=HERE, env={'PATH': '/usr/bin:/bin'},
                             user=VERIFIER, group=VERIFIER, extra_groups=[], pass_fds=(4, 5), stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=0)
    for fd in pipes:
        os.close(fd)
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda s, f: child.send_signal(signal.SIGTERM))
    line = child.stdout.readline(64)
    if line != b'ready\n':
        child.wait()
        refuse('S8')
    try:
        with open('/run/nearai-ready', 'x'):
            pass
        print('READY', relay_capacity(), flush=True)
    except OSError:
        stop(child)
        refuse('S9')
    # Stay attached. Any further launcher status ("unavailable" or anything else) means the bridge is gone:
    # stop the launcher and exit nonzero so the controller replaces this guest. Launcher exit passes through.
    while not select.select([child.stdout], [], [], 5)[0]:
        try:
            os.unlink(CACHE_DIR + '/check-route')
        except FileNotFoundError:
            continue
        os.write(1, b'?')
    if child.stdout.readline(64):
        stop(child)
        refuse('S10')
    sys.exit(child.wait())


if __name__ == '__main__':
    main()
