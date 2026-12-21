"""Offline socket and process lifecycle checks for the launchd relay."""
import socket
import subprocess
import threading
import unittest
from unittest.mock import Mock, patch

import controller


class RelayTest(unittest.TestCase):
    def test_relay_releases_socket_and_permit(self):
        guest = controller.Guest('fixture')
        permits = threading.BoundedSemaphore()
        for outcome in ('complete', 'disconnect', 'timeout', 'failed start'):
            peer, conn = socket.socketpair()
            with self.subTest(outcome=outcome), peer, conn:
                guest.active = 1
                self.assertTrue(permits.acquire(False))
                if outcome == 'disconnect':
                    peer.close()
                else:
                    peer.sendall(b'test')
                    peer.shutdown(socket.SHUT_WR)
                command = {'timeout': ['/bin/sleep', '30'], 'failed start': ['/nonexistent/relay']}.get(outcome, ['/bin/cat'])
                launch = subprocess.Popen
                children = []

                def start(args, **kwargs):
                    child = launch(command, **kwargs)
                    children.append(child)
                    return child

                with patch.object(subprocess, 'Popen', start), patch.object(controller, 'RELAY_MAX', 1):
                    controller.relay(conn, guest, permits)
                self.assertEqual(len(children), 0 if outcome == 'failed start' else 1)
                for child in children:
                    self.assertEqual(child.returncode, -9 if outcome == 'timeout' else 0)
                self.assertEqual(conn.fileno(), -1)
                self.assertEqual(guest.active, 0)
                self.assertTrue(permits.acquire(False))
                permits.release()
                if outcome == 'complete':
                    self.assertEqual(peer.recv(4), b'test')

    def test_only_failure_replaces_a_guest(self):
        from unittest.mock import Mock
        old, replacement = Mock(born=0), Mock(born=0)
        old.route_signal.return_value = replacement.route_signal.return_value = False
        old.alive.side_effect = [True, True, False]
        replacement.alive.return_value = True
        with patch.multiple(controller, signal=Mock(), launchd_socket=Mock(), read_sibling=Mock(), reap=Mock(),
                            clear_ready=Mock(), activate=Mock(), stopping=Mock(),
                            try_boot=Mock(side_effect=[old, replacement])), patch.object(controller.threading, 'Thread'):
            controller.stopping.is_set.side_effect = [False] * 8 + [True]
            self.assertEqual(controller.main(), 0)
            self.assertEqual(old.alive.call_count, 3)
            self.assertEqual(controller.try_boot.call_count, 2)
            old.stop.assert_called_once_with(controller.DRAIN)
            replacement.stop.assert_called_once_with(controller.DRAIN)

    def test_killed_guest_is_reaped(self):
        from unittest.mock import Mock
        guest = controller.Guest('fixture')
        guest.serve = Mock()
        guest.serve.poll.return_value = None
        guest.serve.wait.side_effect = [subprocess.TimeoutExpired('serve', 5), -9]
        with patch.multiple(controller, clear_ready=Mock(), ctl=Mock(), absent=Mock(return_value=False)):
            guest.stop(0)
        guest.serve.kill.assert_called_once()
        self.assertEqual(guest.serve.wait.call_count, 2)


class AdmissionTest(unittest.TestCase):
    def test_real_relay_saturation_disconnect_and_recovery(self):
        import os
        import queue
        import sys
        import tempfile
        import time
        from unittest.mock import Mock

        launch = subprocess.Popen
        bridges = queue.Queue()
        guest = controller.Guest('fixture')
        guest.ready = True
        guest.chats = guest.reads = threading.BoundedSemaphore(2)
        guest.serve = Mock()
        guest.serve.poll.return_value = None

        def start(args, **kwargs):
            bridge, child = socket.socketpair()
            with child:
                command = [sys.executable, '-B', '-c',
                           f'import socket, relay; relay.forward(socket.socket(fileno={child.fileno()}))']
                process = launch(command, pass_fds=(child.fileno(),), cwd=os.path.dirname(__file__), **kwargs)
            bridge.settimeout(3)
            bridges.put(bridge)
            return process

        with tempfile.TemporaryDirectory(dir='/tmp') as directory, socket.socket(socket.AF_UNIX) as listener, \
                patch.object(controller, 'stopping', threading.Event()), patch.object(subprocess, 'Popen', start), \
                patch.object(controller, 'lane_capacity', return_value=1):
            path = directory + '/test'
            listener.bind(path)
            listener.listen()
            worker = threading.Thread(target=controller.accept_loop, args=(listener, [guest]), daemon=True)
            worker.start()

            def connect(request):
                client = socket.socket(socket.AF_UNIX)
                self.addCleanup(client.close)
                client.settimeout(3)
                client.connect(path)
                if request:
                    client.sendall(request)
                return client

            def admitted(request):
                client = connect(request)
                bridge = bridges.get(timeout=3)
                self.addCleanup(bridge.close)
                self.assertEqual(bridge.recv(1024), request)
                return client, bridge

            def wait_active(count):
                end = time.monotonic() + 3
                while guest.active != count and time.monotonic() < end:
                    time.sleep(0.01)
                self.assertEqual(guest.active, count)

            try:
                observer, status = admitted(b'GET /v1/models HTTP/1.1\r\n\r\n')
                status.sendall(b'proof')
                self.assertEqual(observer.recv(32), b'proof')
                observer.sendall(b'GET /v1/status HTTP/1.1\r\n\r\n')
                self.assertEqual(status.recv(32), b'GET /v1/status HTTP/1.1\r\n\r\n')
                self.assertIn(b'503', connect(b'GET /').recv(256))
                chat, pending = admitted(b'POST /v1/chat/completions HTTP/1.1\r\n\r\n')
                self.assertIn(b'503', connect(b'POST /').recv(256))
                chat.close()
                self.assertEqual(pending.recv(1), b'')
                pending.close()  # like Node HTTP, close the cancelled response on client FIN
                wait_active(1)
                retry, replacement = admitted(b'POST /')
                retry.shutdown(socket.SHUT_WR)
                self.assertEqual(replacement.recv(1), b'')
                replacement.sendall(b'reply')
                replacement.close()
                self.assertEqual(retry.recv(32), b'reply')
                observer.close()
                self.assertEqual(status.recv(1), b'')
                status.close()
                wait_active(0)
            finally:
                controller.stopping.set()
                connect(b'')
                worker.join(3)
            self.assertFalse(worker.is_alive())


class OwnershipTest(unittest.TestCase):
    def test_launch_crash_and_reap(self):
        import tempfile
        from pathlib import Path
        from unittest.mock import Mock

        for stage in ('before run', 'after run', 'before egress', 'wrong marker', 'wrong image', 'wrong name'):
            with self.subTest(stage=stage), tempfile.TemporaryDirectory() as directory, \
                    patch.object(controller, 'OWNED', directory), patch.object(controller, 'clear_ready'):
                guest = controller.Guest('fixture')
                record = Path(directory, guest.name)
                state = {'running': False}
                info = {'id': 'other' if stage == 'wrong name' else guest.name, 'configuration': {
                    'image': {'descriptor': {'digest': 'other' if stage == 'wrong image' else 'fixture'}},
                    'initProcess': {'environment': [] if stage == 'wrong marker' else ['RUN_MARKER=' + guest.name]}}}

                def ctl(args, *a, **kw):
                    if args[0] == 'run':
                        self.assertEqual(record.read_text(), 'fixture\n')
                        state['running'] = stage != 'before run'
                        if stage in ('before run', 'after run'):
                            raise SystemExit('crash')
                    elif args[0] == 'exec':
                        raise SystemExit('crash')
                    elif args[0] == 'stop':
                        self.assertFalse(stage.startswith('wrong'))
                        state['running'] = False
                    else:
                        self.assertEqual(args[0], 'list')
                    return subprocess.CompletedProcess(args, 0, guest.name if state['running'] else '')

                image = {'configuration': {'descriptor': {'digest': 'fixture'}}}
                with patch.multiple(controller, ctl=ctl, inspect=Mock(side_effect=lambda args, *a: image if args[0] == 'image' else info if state['running'] else {})):
                    if stage.startswith('wrong'):
                        with self.assertRaisesRegex(RuntimeError, 'guest inspect'):
                            guest.start('', '')
                        guest.stop(0)
                    else:
                        with self.assertRaises(SystemExit):
                            guest.start('', '')
                    self.assertTrue(record.exists())
                    controller.reap()
                    if stage == 'before run':
                        self.assertTrue(record.exists())
                        state['running'] = True
                        controller.reap()
                    self.assertEqual(record.exists(), stage.startswith('wrong'))
                    self.assertEqual(state['running'], stage.startswith('wrong'))


class AdmissionBudgetTest(unittest.TestCase):
    def test_resource_headroom_and_lifetimes(self):
        import resource
        import relay

        with patch.object(controller.os, 'listdir', return_value=list(range(6))), \
                patch.object(controller.os, 'sysconf', return_value=256), \
                patch.object(resource, 'getrlimit') as limits:
            limits.side_effect = [(256, 256), (resource.RLIM_INFINITY, resource.RLIM_INFINITY)]
            self.assertEqual(controller.lane_capacity(), 27)
            limits.side_effect = [(resource.RLIM_INFINITY, resource.RLIM_INFINITY), (10, 10)]
            self.assertEqual(controller.lane_capacity(), 4)
        self.assertGreaterEqual(controller.CHAT_MAX - controller.HEADER_WAIT, 175 + 10)
        self.assertGreaterEqual(controller.RELAY_MAX - controller.HEADER_WAIT, 600 + 5)
        self.assertGreaterEqual(relay.LIFETIME, controller.RELAY_MAX)

    def test_failed_worker_refuses_and_returns_permit(self):
        from unittest.mock import Mock

        guest = controller.Guest('fixture')
        guest.ready = True
        guest.chats = guest.reads = threading.BoundedSemaphore(2)
        guest.serve = Mock()
        guest.serve.poll.return_value = None
        permits = threading.BoundedSemaphore()
        peer, conn = socket.socketpair()
        with peer, conn, patch.object(threading.Thread, 'start', side_effect=RuntimeError):
            controller.admit(conn, guest, permits, 1)
            self.assertTrue(peer.recv(256).startswith(b'HTTP/1.1 503'))
            self.assertEqual(guest.active, 0)
            self.assertTrue(permits.acquire(False))


class HandshakeTest(unittest.TestCase):
    def test_handoff_interrupts_unwinds_and_recovers(self):
        import os
        import select
        from unittest.mock import Mock
        stop = threading.Event()
        image = {'configuration': {'descriptor': {'digest': 'image'}}}
        for case in ('blocked write', 'partial', 'eof', 'cancel write', 'cancel read', 'cancel ready', 'success'):
            stop.clear()
            guest = controller.Guest('image')
            r, w = os.pipe()
            out, reply = os.pipe()
            proc = Mock(stdin=os.fdopen(w, 'wb', buffering=0), stdout=os.fdopen(out, 'rb', buffering=0))
            proc.poll.return_value = None
            cache = 'x' * controller.MAX_BLOB if case.endswith('write') or case == 'success' else ''
            timeout = 0.3 if case in ('blocked write', 'partial') else 10
            with self.subTest(case=case), os.fdopen(r, 'rb', buffering=0) as reader, \
                    os.fdopen(reply, 'wb', buffering=0) as writer, \
                    patch.multiple(controller, Guest=Mock(return_value=guest), stopping=stop, READY_WAIT=timeout,
                                   near_key=Mock(return_value='key'), ensure_system=Mock(), inspect=Mock(return_value=image),
                                   owned_guest=Mock(return_value=True), record=Mock(), cleanup=Mock(), clear_ready=Mock(),
                                   ctl=Mock(return_value=Mock(returncode=0, stdout='EGRESS_OK')),
                                   take_cache=Mock(return_value=cache)), patch.object(subprocess, 'Popen', return_value=proc):
                if case == 'cancel ready':
                    read = proc.stdout.read

                    def cancel_on_newline(size):
                        byte = read(size)
                        if byte == b'\n':
                            stop.set()
                        return byte

                    proc.stdout.read = cancel_on_newline
                results = []

                def boot():
                    try:
                        results.append(controller.boot('image', 'digest'))
                    except RuntimeError as error:
                        results.append(str(error))

                thread = threading.Thread(target=boot, daemon=True)
                thread.start()
                self.assertTrue(select.select([reader], [], [], 2)[0])
                if case.endswith('write'):
                    self.assertEqual(reader.read(1), b'd')
                else:
                    self.assertEqual(reader.read(), f'digest\nkey\n{cache}\n'.encode())
                    if case == 'eof':
                        writer.close()
                    elif case in ('success', 'cancel ready'):
                        writer.write(b'READY 2\n?')
                    else:
                        writer.write(b'REA')
                if case in ('cancel write', 'cancel read'):
                    stop.set()
                thread.join(2)
                self.assertFalse(thread.is_alive())
                if case == 'success':
                    self.assertEqual(results, [guest])
                    self.assertTrue(guest.ready)
                    self.assertTrue(guest.route_signal())
                    guest.stop(0)
                else:
                    self.assertEqual(results, ['serve ready'])
                self.assertFalse(guest.ready)
                self.assertTrue(proc.stdin.closed and proc.stdout.closed)
                proc.terminate.assert_called_once()
                proc.wait.assert_called_once()
                controller.cleanup.assert_called_once_with(guest.name, guest.image)

    def test_shutdown_after_boot_prevents_activation(self):
        from unittest.mock import Mock
        stop = threading.Event()
        stop.set()
        current = [None]
        with patch.multiple(controller, stopping=stop, write_file=Mock()):
            self.assertFalse(controller.activate(Mock(), current))
            controller.write_file.assert_not_called()
            self.assertIsNone(current[0])


class RecoveryTest(unittest.TestCase):
    def test_only_confirmed_route_loss_triggers_recovery(self):
        from unittest.mock import Mock
        import os
        guest = controller.Guest('image')
        guest.serve = Mock()
        r, w = os.pipe()
        with os.fdopen(r, 'rb', buffering=0) as pipe, os.fdopen(w, 'wb', buffering=0) as writer:
            guest.serve.stdout = pipe
            writer.write(b'READY 32\n?')
            self.assertEqual(pipe.readline(64), b'READY 32\n')
            self.assertTrue(guest.route_signal())
            self.assertFalse(guest.route_signal())
        for code, failed in [(0, False), (70, None), (1, None), (75, True)]:
            with patch.object(controller, 'ctl', return_value=Mock(returncode=code)) as run:
                self.assertIs(guest.route_failed(), failed)
                self.assertEqual(run.call_args[0][0][-2:], ['/opt/near/egress.sh', '--check'])
        with patch.object(controller, 'ctl', side_effect=subprocess.TimeoutExpired('exec', 1)):
            self.assertIsNone(guest.route_failed())

    def test_replacement_waits_for_proof_and_drains(self):
        from unittest.mock import Mock
        old, new = controller.Guest('image'), controller.Guest('image')
        old.active = 2  # observer and chat
        old.ready = new.ready = True
        for guest in old, new:
            guest.alive = Mock(return_value=True)
            guest.stop = Mock()
        old.route_signal = Mock(side_effect=[True, False])
        old.route_failed = Mock(return_value=True)
        new.route_signal = Mock(return_value=False)
        new.route_failed = Mock(return_value=False)
        stop = threading.Event()
        timeline = []
        def tick(delay):
            timeline.append(delay)
            self.assertLessEqual(len(timeline), 5)
            if delay == 30:
                self.assertTrue(old.ready)
                self.assertEqual(controller.activate.call_count, 1)
                controller.ctl.assert_not_called()
            elif old.active:
                self.assertFalse(old.ready)
                old.stop.assert_not_called()
                self.assertIs(controller.activate.call_args[0][0], new)
                if len(timeline) == 2:
                    controller.ctl.assert_called_once_with(['exec', '--user', '2001:2001', old.name,
                        '/usr/bin/touch', '/run/nearai-catalog/draining'], 5, cancel=True)
                else:
                    self.assertEqual(controller.ctl.call_count, 2)
                    old.active -= 1
            else:
                old.stop.assert_called_once_with(0)
                stop.set()
        stop.wait = tick
        with patch.multiple(controller, signal=Mock(), launchd_socket=Mock(), read_sibling=Mock(), reap=Mock(),
                            clear_ready=Mock(), activate=Mock(), stopping=stop,
                            ctl=Mock(side_effect=[Mock(returncode=1), Mock(returncode=0)]),
                            try_boot=Mock(side_effect=[old, None, new])), patch.object(threading, 'Thread'):
            self.assertEqual(controller.main(), 0)
            self.assertEqual(controller.try_boot.call_count, 3)
            self.assertEqual(old.route_failed.call_count, 2)
            old.route_signal.assert_called_once()
            self.assertEqual(controller.activate.call_count, 2)
            new.stop.assert_called_once_with(controller.DRAIN)

    def test_shutdown_retires_observers_before_clean_export(self):
        from unittest.mock import Mock
        guest = controller.Guest('image')
        guest.ready = True
        guest.active = 1
        guest.serve = Mock()
        guest.serve.poll.return_value = None
        guest.export_cache = Mock()

        def retire(args, timeout, cancel):
            self.assertEqual(args[-1], '/run/nearai-catalog/draining')
            self.assertFalse(cancel)
            self.assertFalse(guest.ready)
            guest.active -= 1
            return Mock(returncode=0)

        with patch.multiple(controller, stopping=threading.Event(), clear_ready=Mock(), ctl=retire):
            controller.stopping.set()
            guest.stop(0.1)
            guest.export_cache.assert_called_once_with()

    def test_clean_export_and_crash_cannot_restore_a_consumed_snapshot(self):
        import tempfile
        from unittest.mock import Mock
        with tempfile.TemporaryDirectory() as directory, patch.multiple(controller, CACHE_DIR=directory,
                CACHE=directory + '/clean.enc', stopping=threading.Event(), clear_ready=Mock(),
                ctl=Mock(return_value=Mock(returncode=0, stdout='Qw==\n'))):
            guest = controller.Guest('image')
            guest.ready = True
            guest.serve = Mock()
            guest.serve.poll.return_value = None
            controller.save_cache('QUI=')
            self.assertEqual(controller.take_cache(), 'QUI=')
            self.assertEqual(controller.take_cache(), '')
            controller.stopping.set()
            guest.stop(controller.DRAIN)
            self.assertEqual(controller.take_cache(), 'Qw==')
            self.assertEqual(controller.take_cache(), '')
            guest.active = 1
            guest.ready = True
            guest.stop(0)
            self.assertEqual(controller.take_cache(), '')

    def test_nonzero_stop_rechecks_ownership_before_kill(self):
        from unittest.mock import Mock
        for owned in [False, True]:
            with patch.object(controller, 'owned_guest', side_effect=[True, owned]), \
                    patch.object(controller, 'ctl', return_value=Mock(returncode=1)) as ctl, \
                    patch.object(controller, 'absent', return_value=False):
                controller.cleanup('guest', 'image')
                self.assertEqual([call[0][0][0] for call in ctl.call_args_list], ['stop', 'kill'] if owned else ['stop'])

    def test_guest_admission_releases_host_permit_on_refusal(self):
        from unittest.mock import Mock
        guest = controller.Guest('image')
        guest.ready = True
        guest.serve = Mock()
        guest.serve.poll.return_value = None
        guest.chats = threading.BoundedSemaphore(0)
        permits = threading.BoundedSemaphore()
        peer, conn = socket.socketpair()
        with peer, conn:
            controller.admit(conn, guest, permits, 1)
            self.assertIn(b'503', peer.recv(256))
            self.assertTrue(permits.acquire(False))
            self.assertEqual(guest.active, 0)


class NearKeyTest(unittest.TestCase):
    K1, K2 = 'a' * 30, 'b' * 30

    def run_key(self, out):
        with patch.object(controller.subprocess, 'run', return_value=Mock(stdout=out)) as run:
            try:
                return controller.near_key(), run
            except RuntimeError:
                return None, run

    def test_launchctl_mode_queries_every_boot_and_keeps_nothing(self):
        with patch.object(controller, 'LOGIN_KEY', None):
            self.assertEqual(self.run_key(self.K1 + '\n')[0], self.K1)
            key, run = self.run_key('\n')  # removed from launchctl
            self.assertIsNone(key)
            self.assertEqual(run.call_args.kwargs['env'], {})
            self.assertEqual(self.run_key(self.K2 + '\n')[0], self.K2)

    def test_login_mode_reuses_key_without_launchctl(self):
        with patch.object(controller, 'LOGIN_KEY', self.K1):
            for _ in range(2):
                key, run = self.run_key('')
                self.assertEqual(key, self.K1)
                run.assert_not_called()

    def test_main_mode_selection_and_env_pop(self):
        with patch.dict(controller.os.environ, {'NEARAI_API_KEY': self.K1}), patch.object(controller, 'LOGIN_KEY', None):
            with self.assertRaises(SystemExit), patch.object(controller, 'launchd_socket', side_effect=SystemExit('x')), \
                    patch.object(controller, 'write_file'):
                controller.main(['--login-key'])
            self.assertEqual(controller.LOGIN_KEY, self.K1)
            self.assertNotIn('NEARAI_API_KEY', controller.os.environ)
        with patch.dict(controller.os.environ, {'NEARAI_API_KEY': self.K1}), patch.object(controller, 'LOGIN_KEY', None):
            with self.assertRaises(SystemExit), patch.object(controller, 'launchd_socket', side_effect=SystemExit('x')), \
                    patch.object(controller, 'write_file'):
                controller.main([])
            self.assertIsNone(controller.LOGIN_KEY)
            self.assertNotIn('NEARAI_API_KEY', controller.os.environ)
        with self.assertRaises(SystemExit):
            controller.main(['--bogus'])
