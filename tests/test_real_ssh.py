"""Opt-in loopback OpenSSH tests with disposable keys, server, and remote home."""
import datetime
import os
from pathlib import Path
import pwd
import shutil
import socket
import subprocess
import tempfile
import time
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / 'ssh-remote.sh'


@unittest.skipUnless(os.environ.get('SSH_REMOTE_REAL_TESTS') == '1',
                     'set SSH_REMOTE_REAL_TESTS=1 to start an isolated loopback sshd')
class RealSSHTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='ssh-remote-integration-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.remote = self.root / 'remote'
        self.remote.mkdir()
        self.server = None
        self.server_log = (self.root / 'sshd.log').open('w+')
        self.addCleanup(self.server_log.close)
        self.addCleanup(self.stop_server)
        self.sshd = shutil.which('sshd') or '/usr/sbin/sshd'
        self.assertTrue(Path(self.sshd).is_file(), 'openssh-server must be installed')
        for name in ('host', 'client'):
            subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(self.root / name)], check=True)
        self.username = pwd.getpwuid(os.getuid()).pw_name
        # ForceCommand confines remote cwd/HOME to the fixture, including audit logs.
        self.force = self.root / 'remote-shell'
        self.force.write_text('#!/bin/sh\nexport HOME=' + str(self.remote) + '\ncd "$HOME" || exit\nexec /bin/sh -c "$SSH_ORIGINAL_COMMAND"\n')
        self.force.chmod(0o700)
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            self.port = sock.getsockname()[1]
        self.config = self.root / 'sshd_config'
        self.client_config = self.root / 'ssh_config'
        self.client_config.write_text(f'''Host 127.0.0.1
    Port {self.port}
    IdentityFile {self.root / 'client'}
    IdentitiesOnly yes
    StrictHostKeyChecking yes
    UserKnownHostsFile {self.root / 'known_hosts'}
    GlobalKnownHostsFile /dev/null
''')
        self.client_config.chmod(0o600)
        # Pin the disposable server's key; never disable host verification.
        (self.root / 'known_hosts').write_text(f'[127.0.0.1]:{self.port} ' + (self.root / 'host.pub').read_text())
        (self.root / 'hosts.conf').write_text(f'local 127.0.0.1 {self.username}\n')
        (self.root / 'hosts.conf').chmod(0o600)
        self.env = dict(os.environ, SSH_HOSTS_CONF=str(self.root / 'hosts.conf'),
                        SSH_AUDIT_LOG_DIR=str(self.root / 'audit'), SSH_REMOTE_SSH_CONFIG=str(self.client_config))
        self.start_server(sftp=True)

    def stop_server(self):
        if self.server is not None:
            self.server.terminate()
            try:
                self.server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.server.kill()
                self.server.wait(timeout=5)
            self.server = None

    def start_server(self, sftp):
        self.stop_server()
        sftp_server = next((p for p in ('/usr/lib/openssh/sftp-server', '/usr/libexec/openssh/sftp-server') if Path(p).exists()), None)
        self.assertTrue(sftp_server, 'OpenSSH SFTP server must be installed')
        self.config.write_text(f'''ListenAddress 127.0.0.1
Port {self.port}
HostKey {self.root / 'host'}
PidFile {self.root / 'sshd.pid'}
AuthorizedKeysFile {self.root / 'client.pub'}
StrictModes no
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
PermitRootLogin prohibit-password
AllowUsers {self.username}
ForceCommand {self.force}
''' + (f'Subsystem sftp {sftp_server}\n' if sftp else ''))
        self.server = subprocess.Popen([self.sshd, '-D', '-e', '-f', str(self.config)], stdout=self.server_log, stderr=self.server_log)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if self.server.poll() is not None:
                self.server_log.flush()
                self.fail('sshd failed: ' + (self.root / 'sshd.log').read_text())
            try:
                with socket.create_connection(('127.0.0.1', self.port), timeout=0.2):
                    return
            except OSError:
                time.sleep(0.05)
        self.fail('sshd did not become ready')

    def run_script(self, *args, stdin=''):
        return subprocess.run(['bash', str(SCRIPT), *args], input=stdin, text=True, cwd=self.root,
                              env=self.env, capture_output=True, timeout=20)

    def test_command_stdin_status_and_diagnostics(self):
        result = self.run_script('local', 'bash -s', stdin='echo actual-ssh\nexit 17\n')
        self.assertEqual(result.returncode, 17, result.stderr)
        self.assertEqual(result.stdout, 'actual-ssh\n')
        logs = ''.join(p.read_text() for p in (self.remote / '.ssh-audit').glob('*.log'))
        self.assertIn('FAILED (exit 17)', logs)
        result = self.run_script('doctor', 'local')
        self.assertEqual(result.returncode, 0, result.stderr)

    def transfer_roundtrip(self, fallback):
        payload = bytes(range(256)) * 4096
        (self.root / 'source file').write_bytes(payload)
        destination = self.remote / "file ' literal"
        result = self.run_script('scp', 'source file', f'local:{destination}')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual('trying base64' in result.stderr, fallback)
        self.assertEqual(destination.read_bytes(), payload)
        result = self.run_script('scp', f'local:{destination}', 'download')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.root / 'download').read_bytes(), payload)

    def test_sftp_transfers(self):
        self.transfer_roundtrip(fallback=False)

    def test_missing_sftp_base64_fallback(self):
        self.start_server(sftp=False)
        self.transfer_roundtrip(fallback=True)

    def test_tty_allocates_pseudo_terminal_and_propagates_status(self):
        result = self.run_script('--tty', 'local',
                                 'if [ -t 1 ] && [ -t 2 ]; then echo has-tty; else echo no-tty; fi;'
                                 ' if [ -t 0 ]; then echo stdin-tty; fi; exit 17')
        self.assertEqual(result.returncode, 17, result.stderr)
        # text=True applies universal newlines, so the CRLF is checked separately.
        self.assertIn('has-tty\n', result.stdout, repr(result.stdout))
        self.assertNotIn('stdin-tty', result.stdout, 'tty runs must not expose stdin as a terminal')
        self.assertNotIn('Connection to', result.stderr, 'terminal modes quiet ssh connection notices')
        logs = ''.join(p.read_text() for p in (self.remote / '.ssh-audit').glob('*.log'))
        self.assertIn('[tty] ', logs)
        self.assertIn('FAILED (exit 17)', logs)

    def test_tty_rewrites_newlines_to_crlf(self):
        raw = subprocess.run(['bash', str(SCRIPT), '--tty', 'local', 'printf "a\nb\n"'],
                             capture_output=True, cwd=self.root, env=self.env, timeout=20)
        self.assertEqual(raw.returncode, 0, raw.stderr)
        self.assertIn(b'a\r\nb\r\n', raw.stdout, raw.stdout)

    def test_no_pseudo_terminal_without_tty_flag(self):
        result = self.run_script('local', 'if [ -t 1 ]; then echo has-tty; else echo no-tty; fi')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, 'no-tty\n')

    def test_tty_does_not_hang_on_piped_stdin(self):
        # A pty has no EOF; this hangs if tty runs ever forward a closed pipe again.
        result = self.run_script('--tty', 'local', 'printf "%s|" "$PAGER"; cat', stdin='unused\n')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.replace('\r', ''), 'cat|')

    def test_prune_over_actual_ssh(self):
        audit = self.remote / '.ssh-audit'
        audit.mkdir(exist_ok=True)
        old = (datetime.date.today() - datetime.timedelta(days=200)).isoformat()
        source = audit / f'{old}.log'
        source.write_text('remote record\n')
        today = (audit / f'{datetime.date.today().isoformat()}.log')
        today.write_text('active record\n')
        result = self.run_script('prune', '--apply', '--remote', 'local')
        self.assertEqual(result.returncode, 0, result.stderr)
        archive = audit / f'{old}.log.gz'
        self.assertTrue(archive.exists())
        self.assertFalse(source.exists())
        self.assertTrue(today.exists())
        self.assertEqual(subprocess.run(['gzip', '-dc', str(archive)], capture_output=True,
                                        text=True).stdout, 'remote record\n')
    def test_revision_automation_overrides_ssh_config(self):
        with self.client_config.open('a') as config:
            config.write('    RequestTTY force\n')
        result = self.run_script('local', 'test ! -t 0 && echo stream; echo err >&2')
        self.assertEqual((result.stdout, result.stderr), ('stream\n', 'err\n'))
        self.transfer_roundtrip(False)

    def test_revision_deadline(self):
        result = self.run_script('--timeout', '2', '--tty', 'local', 'echo ready; read -rt 8 x </dev/tty')
        self.assertIn('ready', result.stdout)
        self.assertEqual(result.returncode, 124, result.stderr)
        self.assertTrue(any('exit=124' in p.read_text() for p in (self.root / 'audit').rglob('*.log')))

    def test_revision_interactive(self):
        import fcntl
        import pty
        import select
        import signal
        import struct
        import termios
        master, slave = pty.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)
        before = termios.tcgetattr(slave)
        command = ('test -t 0 && test -t 1 && test -t 2 || exit 9; echo READY; '
                   'read -rt 10 value || exit 8; echo reply:$value; stty size; exit 17')
        for cancel in (False, True):
            p = subprocess.Popen(['bash', str(SCRIPT), '--interactive', 'local', command],
                                 stdin=slave, stdout=slave, stderr=slave, env=self.env,
                                 cwd=self.root, start_new_session=True)
            try:
                data = b''
                end = time.monotonic() + 8
                while b'READY' not in data and p.poll() is None and time.monotonic() < end:
                    if select.select([master], [], [], .1)[0]:
                        data += os.read(master, 4096)
                self.assertIn(b'READY', data)
                if cancel:
                    p.terminate()
                    self.assertEqual(p.wait(timeout=5), 143)
                    self.assertEqual(termios.tcgetattr(slave), before)
                    break
                fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', 34, 102, 0, 0))
                os.killpg(p.pid, signal.SIGWINCH)
                time.sleep(.2)
                os.write(master, b'bluebird\n')
                self.assertEqual(p.wait(timeout=5), 17)
                while select.select([master], [], [], .1)[0]:
                    data += os.read(master, 4096)
                self.assertIn(b'reply:bluebird', data)
                self.assertIn(b'34 102', data)
                for folder in (self.root / 'audit', self.remote / '.ssh-audit'):
                    log = ''.join(path.read_text() for path in folder.rglob('*.log'))
                    self.assertIn('interactive', log)
                    self.assertIn('event=start', log)
                    self.assertIn('event=finish exit=17', log)
                    self.assertNotIn('bluebird', log)
            finally:
                if p.poll() is None:
                    os.killpg(p.pid, signal.SIGKILL)
                    p.wait()
