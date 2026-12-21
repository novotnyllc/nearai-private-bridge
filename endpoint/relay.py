"""Raw stdio relay to the guest bridge. Run as uid 2002: /usr/bin/python3 -I /opt/near/relay.py
Connects only to 127.0.0.1:28142 and copies bytes without parsing. Stdin EOF half-closes the socket, and socket EOF ends the relay.
"""
import os, select, socket, sys, time

PORT = 28142
LIFETIME = 600 + 5 + 10  # quiet status stream, challenge and HTTP header deadline
LIMIT = 256 * 1024 * 1024


def refuse(code):
    sys.stderr.write(f'RELAY_REFUSE {code}\n')
    sys.exit(70)


def forward(sock):
    # One chunk per direction. A blocked reader must not hide cancellation or the deadline.
    sock.setblocking(False)
    for fd in (0, 1):
        os.set_blocking(fd, False)
    eof = False
    upstream = downstream = b''
    total = 0
    end = time.monotonic() + LIFETIME
    while True:
        readers = ([] if eof or upstream else [0]) + ([] if downstream else [sock])
        writers = ([sock] if upstream else []) + ([1] if downstream else [])
        readable, writable, _ = select.select(readers, writers, [], max(0, end - time.monotonic()))
        if time.monotonic() >= end:
            refuse('R4')
        try:
            if 0 in readable:
                upstream = os.read(0, 65536)
                if not upstream:
                    eof = True
                    sock.shutdown(socket.SHUT_WR)
                total += len(upstream)
            if sock in readable:
                downstream = sock.recv(65536)
                if not downstream:
                    return
                total += len(downstream)
            if total > LIMIT:
                refuse('R5')
            if sock in writable:
                upstream = upstream[sock.send(upstream):]
            if 1 in writable:
                downstream = downstream[os.write(1, downstream):]
        except (BlockingIOError, InterruptedError):
            continue


def main():
    if os.getuid() != 2002 or not sys.flags.isolated:
        refuse('R1')
    marker = os.environ.get('RUN_MARKER', '')
    if not marker or socket.gethostname() != marker:
        refuse('R2')
    try:
        sock = socket.create_connection(('127.0.0.1', PORT), timeout=10)
    except OSError:
        refuse('R3')
    with sock:
        forward(sock)


if __name__ == '__main__':
    main()
