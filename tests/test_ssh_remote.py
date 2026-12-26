"""Offline integration tests: fake SSH executes the actual quoted remote command."""
import datetime
import gzip
import os
import json
import stat
import signal
import time
from pathlib import Path
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / 'ssh-remote.sh'


def days_ago(days):
    return (datetime.date.today() - datetime.timedelta(days=days)).isoformat()


class WrapperHarness(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.remote = self.root / 'remote'
        self.remote.mkdir()
        self.bin = self.root / 'bin'
        self.bin.mkdir()
        self.conf = self.root / 'hosts.conf'
        self.conf.write_text('web 127.0.0.1 admin\ndb ::1 admin\n')
        self.conf.chmod(0o600)
        self.env = dict(os.environ, PATH=f'{self.bin}:{os.environ["PATH"]}',
                        SSH_HOSTS_CONF=str(self.conf), SSH_AUDIT_USER='tester',
                        SSH_AUDIT_LOG_DIR=str(self.root / 'logs'),
                        TEST_REMOTE=str(self.remote), TEST_CALLS=str(self.root / 'calls'))
        self.executable('ssh', '''#!/usr/bin/env bash
printf 'ssh\\n' >> "$TEST_CALLS"
printf '%s\\n' "$@" > "$TEST_REMOTE/ssh-args"
[[ "${1:-}" == -tt ]] && shift
[[ "$1" == -o && "$2" == BatchMode=yes ]] || exit 90
while [[ "${1:-}" == -o || "${1:-}" == -F ]]; do shift 2; done
shift # destination
export HOME="$TEST_REMOTE"
cd "$HOME" || exit
# Real SSH always drains stdin, then forwards it to the remote command. Draining
# unconditionally reproduces loops that feed on a pipe SSH would otherwise eat.
input=$(cat)
if [[ "${TEST_TRUNCATE_UPLOAD:-}" == 1 && "$*" == *'Incomplete upload'* ]]; then
  printf '%s' "$input" | head -c 4 | bash -c "$*"
  exit $?
fi
printf '%s' "$input" | exec bash -c "$*"
''')
        self.executable('scp', '''#!/usr/bin/env bash
printf 'scp\\n' >> "$TEST_CALLS"
printf '%s\\n' "$@" > "$TEST_REMOTE/scp-args"
echo "${TEST_SCP_ERROR:-subsystem request failed on channel 0}" >&2
exit "${TEST_SCP_STATUS:-1}"
''')

    def executable(self, name, content):
        path = self.bin / name
        path.write_text(content)
        path.chmod(0o755)

    def run_script(self, *args, stdin='', **env):
        return subprocess.run(['bash', str(SCRIPT), *args], input=stdin, text=True,
                              cwd=self.root, env=dict(self.env, **env), capture_output=True)

    def logs(self, remote=False):
        folder = self.remote / '.ssh-audit' if remote else self.root / 'logs'
        return ''.join(p.read_text() for p in folder.rglob('*.log'))


class SSHRemoteTests(WrapperHarness):
    def test_command_stdin_and_exit_code(self):
        result = self.run_script('web', 'bash -s', stdin='echo from-stdin\nexit 17\n')
        self.assertEqual(result.returncode, 17, result.stderr)
        self.assertEqual(result.stdout, 'from-stdin\n')
        self.assertIn('FAILED (exit 17)', self.logs())

    def test_tty_flag_reaches_ssh_and_suppresses_pagers(self):
        result = self.run_script('--tty', 'web',
                                 'printf "%s|%s|%s\\n" "$PAGER" "$GIT_PAGER" "$TERM"',
                                 PAGER='sentinel-pager', SSH_TTY_TERM='vt100')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), 'cat|cat|vt100')
        self.assertIn('-tt', (self.remote / 'ssh-args').read_text().split())

    def test_tty_defaults_term_away_from_dumb(self):
        result = self.run_script('--tty', 'web', 'printf "%s" "$TERM"', TERM='dumb')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, 'xterm-256color')

    def test_tty_mode_tags_audit_records(self):
        result = self.run_script('--tty', 'web', 'echo tty-marker')
        self.assertEqual(result.returncode, 0, result.stderr)
        local_logs, remote_logs = self.logs(), self.logs(remote=True)
        self.assertIn('[tty] admin@127.0.0.1: echo tty-marker', local_logs)
        self.assertIn('[tty] echo tty-marker', remote_logs)
        self.assertNotIn('[interactive]', local_logs + remote_logs)
        result = self.run_script('web', 'echo plain-marker')
        self.assertEqual(result.returncode, 0, result.stderr)
        local_logs, remote_logs = self.logs(), self.logs(remote=True)
        self.assertIn('admin@127.0.0.1: echo plain-marker', local_logs)
        self.assertIn('echo plain-marker', remote_logs)
        self.assertNotIn('[tty] admin@127.0.0.1: echo plain-marker', local_logs)
        self.assertNotIn('[tty] echo plain-marker', remote_logs)

    def test_terminal_modes_quiet_ssh_notices(self):
        result = self.run_script('--tty', 'web', 'true')
        self.assertEqual(result.returncode, 0, result.stderr)
        args = (self.remote / 'ssh-args').read_text().splitlines()
        self.assertIn('LogLevel=ERROR', args)
        self.assertIn('EscapeChar=none', args)
        result = self.run_script('web', 'true')
        self.assertEqual(result.returncode, 0, result.stderr)
        args = (self.remote / 'ssh-args').read_text().splitlines()
        self.assertNotIn('LogLevel=ERROR', args)
        self.assertIn('RequestTTY=no', args)

    def test_without_tty_no_pseudo_terminal_is_requested(self):
        result = self.run_script('web', 'printf "%s|%s" "$PAGER" "$TERM"', PAGER='sentinel-pager')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn('-tt', (self.remote / 'ssh-args').read_text().split())
        # Pager and TERM are left exactly as inherited: tty mode must be opt-in only.
        self.assertEqual(result.stdout.split('|')[0], 'sentinel-pager')

    def test_tty_rejected_where_it_cannot_apply(self):
        for args in (('--tty', 'all', 'true'), ('--tty', 'doctor'), ('--tty', 'hosts'),
                     ('--tty', 'prune'), ('--tty', 'scp', 'local.conf', 'web:/tmp/x')):
            result = self.run_script(*args)
            self.assertNotEqual(result.returncode, 0, args)
            self.assertIn('--tty cannot be combined with', result.stderr, args)

    def test_audit_user_env_cannot_spoof_operator_and_logs_are_single_line(self):
        user = "someone'; touch INJECTED; #\nforged\rentry"
        command = "printf '%s' \"quoted ' value\"\n# multiline\rcomment"
        result = self.run_script('web', command, SSH_AUDIT_USER=user,
                                 SSH_REMOTE_RUN_ID='forged-run-id')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "quoted ' value")
        self.assertFalse((self.remote / 'INJECTED').exists())
        operator = subprocess.check_output(['whoami'], text=True).strip()
        for content in (self.logs(), self.logs(remote=True)):
            self.assertEqual(len(content.splitlines()), 2)
            self.assertIn('\\n', content)
            self.assertIn('\\r', content)
            self.assertIn(f'] {operator}:', content)
            self.assertNotIn('forged', content)
            self.assertNotIn('forged-run-id', content)

    def test_remote_audit_failure_prevents_execution(self):
        (self.remote / '.ssh-audit').write_text('not a directory')
        result = self.run_script('web', 'touch SHOULD_NOT_RUN')
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.remote / 'SHOULD_NOT_RUN').exists())

    def test_local_audit_failure_prevents_connection(self):
        blocked = self.root / 'blocked'
        blocked.write_text('not a directory')
        result = self.run_script('web', 'true', SSH_AUDIT_LOG_DIR=str(blocked))
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.root / 'calls').exists())

    def test_binary_upload_and_download_with_quoted_paths(self):
        payload = bytes(range(256)) * 8192  # Larger than an OS command argument.
        source = self.root / '-source file'
        source.write_bytes(payload)
        remote_path = "file ' $(touch INJECTED)"
        result = self.run_script('scp', source.name, f'web:{remote_path}')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.remote / remote_path).read_bytes(), payload)
        result = self.run_script('scp', f'web:{remote_path}', 'download')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.root / 'download').read_bytes(), payload)
        self.assertFalse((self.remote / 'INJECTED').exists())

    def test_missing_download_preserves_existing_destination(self):
        destination = self.root / 'existing'
        destination.write_text('keep me')
        result = self.run_script('scp', 'web:missing', str(destination))
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(destination.read_text(), 'keep me')
        self.assertFalse(list(self.root.glob('*.ssh-remote.*')))
        self.assertIn('FAILED', self.logs(remote=True))

    def test_missing_upload_does_not_create_remote_file(self):
        result = self.run_script('scp', 'missing', 'web:target')
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.remote / 'target').exists())

    def test_truncated_upload_preserves_existing_destination(self):
        (self.root / 'source').write_text('more than three bytes')
        (self.remote / 'target').write_text('keep me')
        result = self.run_script('scp', 'source', 'web:target', TEST_TRUNCATE_UPLOAD='1')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Incomplete upload', result.stderr)
        self.assertEqual((self.remote / 'target').read_text(), 'keep me')
        self.assertFalse(list(self.remote.glob('*.ssh-remote.*')))

    def test_transfer_audit_failure_warns_without_changing_status(self):
        (self.remote / '.ssh-audit').write_text('not a directory')
        result = self.run_script('scp', 'source', 'web:target', TEST_SCP_STATUS='0')
        self.assertEqual(result.returncode, 0)
        self.assertIn('Warning: Could not write remote transfer audit', result.stderr)

    def test_directory_destinations(self):
        (self.root / 'file').write_text('contents')
        (self.remote / 'folder').mkdir()
        result = self.run_script('scp', 'file', 'web:folder')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.remote / 'folder/file').read_text(), 'contents')
        (self.root / 'folder').mkdir()
        result = self.run_script('scp', 'web:folder/file', 'folder')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.root / 'folder/file').read_text(), 'contents')

    def test_generic_scp_failure_is_reported_without_fallback(self):
        result = self.run_script('scp', 'source', 'web:target',
                                 TEST_SCP_ERROR='Connection closed', TEST_SCP_STATUS='23')
        self.assertEqual(result.returncode, 23)
        self.assertIn('Connection closed', result.stderr)
        self.assertNotIn('trying base64', result.stderr)

    def test_bad_endpoints_rejected_before_connection(self):
        for args in [('unknown:path', 'local'), ('web:path', 'db:path'),
                     ('local', 'another'), ('local', ':path'), ('local', 'web:')]:
            with self.subTest(args=args):
                result = self.run_script('scp', *args)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse((self.root / 'calls').exists())

    def test_ipv6_scp_address_is_bracketed(self):
        result = self.run_script('scp', 'file', 'db:target', TEST_SCP_STATUS='0', TEST_SCP_ERROR='')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('admin@[::1]:target', (self.remote / 'scp-args').read_text())

    def test_invalid_config_rejected(self):
        for content in ['', '# comment\n', 'web host\n', '../escape host admin\n',
                        'web host admin extra\n', 'all host admin\n',
                        'web host admin\nweb other admin\n', 'web -host admin\n']:
            with self.subTest(content=content):
                self.conf.write_text(content)
                result = self.run_script('hosts')
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('Error:', result.stderr)

    def test_all_continues_after_failure(self):
        result = self.run_script('all', 'echo reached; exit 7')
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout.count('reached'), 2)

    def test_config_without_final_newline(self):
        self.conf.write_text('# comment\n\nweb host admin')
        result = self.run_script('hosts')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('web', result.stdout)

    def test_audit_permissions_and_existing_file_repair(self):
        for remote in (False, True):
            base = self.remote / '.ssh-audit' if remote else self.root / 'logs' / 'web-127.0.0.1'
            base.mkdir(parents=True)
            base.chmod(0o755)
            log = base / (time.strftime('%Y-%m-%d') + '.log')
            log.write_text('existing record\n')
            log.chmod(0o644)
        result = self.run_script('web', 'true')
        self.assertEqual(result.returncode, 0, result.stderr)
        for base in (self.root / 'logs', self.remote / '.ssh-audit'):
            for path in [base, *base.rglob('*')]:
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o700 if path.is_dir() else 0o600)

    def test_directory_collisions_are_failures(self):
        (self.root / 'file').write_text('upload')
        (self.remote / 'folder' / 'file').mkdir(parents=True)
        result = self.run_script('scp', 'file', 'web:folder')
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(list((self.remote / 'folder' / 'file').iterdir()), [])
        (self.remote / 'file').write_text('download')
        (self.root / 'folder' / 'file').mkdir(parents=True)
        result = self.run_script('scp', 'web:file', 'folder')
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(list((self.root / 'folder' / 'file').iterdir()), [])
        self.assertFalse(list(self.root.rglob('*.ssh-remote.*')))

    def test_json_roundtrip_and_command_results(self):
        user = 'operator "name"\\value\n\t雪'
        result = self.run_script('--audit-format', 'json', 'web', 'echo "hello"; exit 19', SSH_AUDIT_USER=user)
        self.assertEqual(result.returncode, 19, result.stderr)
        ids = set()
        for base in (self.root / 'logs', self.remote / '.ssh-audit'):
            records = [json.loads(line) for path in base.rglob('*.jsonl') for line in path.read_text().splitlines()]
            self.assertEqual([r['event'] for r in records], ['start', 'finish'])
            # SSH_AUDIT_USER is ignored: the operator is the invoking account.
            self.assertEqual(records[0]['operator'],
                             subprocess.check_output(['whoami'], text=True).strip())
            self.assertNotEqual(records[0]['operator'], user)
            self.assertIsNone(records[0]['exit_status'])
            self.assertIsNone(records[0]['finished_at'])
            self.assertEqual(records[1]['exit_status'], 19)
            self.assertGreaterEqual(records[1]['duration_seconds'], 0)
            ids.update(r['run_id'] for r in records)
        self.assertEqual(len(ids), 1)

    def test_groups_deduplicate_sort_and_validate(self):
        groups = self.root / 'groups.conf'
        groups.write_text('production web db web\n')
        groups.chmod(0o600)
        result = self.run_script('@production', 'echo reached', SSH_HOST_GROUPS_CONF=str(groups))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.count('reached'), 2)
        self.assertLess(result.stdout.index('=== db'), result.stdout.index('=== web'))
        self.assertIn('Host summary', result.stdout)
        for content in ['bad unknown\n', 'bad web\nbad db\n', 'empty\n']:
            groups.write_text(content)
            result = self.run_script('groups', SSH_HOST_GROUPS_CONF=str(groups))
            self.assertNotEqual(result.returncode, 0)
        result = self.run_script('@', 'true')
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn('bad array subscript', result.stderr)

    def test_help_without_config_and_invalid_options(self):
        self.conf.unlink()
        result = self.run_script('--help')
        self.assertEqual(result.returncode, 0)
        self.assertIn('doctor', result.stdout)
        for options in [('--jobs', '0'), ('--jobs', 'abc'), ('--audit-format', 'xml'), ('--unknown',)]:
            result = self.run_script(*options)
            self.assertNotEqual(result.returncode, 0)

    def test_connection_options_and_doctor(self):
        result = self.run_script('doctor', 'web', SSH_CONNECT_TIMEOUT='7', SSH_KEEPALIVE_INTERVAL='9', SSH_KEEPALIVE_COUNT='2')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('OK web', result.stdout)
        args = (self.remote / 'ssh-args').read_text()
        for option in ['ConnectTimeout=7', 'ServerAliveInterval=9', 'ServerAliveCountMax=2']:
            self.assertIn(option, args)
        self.assertFalse(list(self.remote.rglob('.doctor.*')))
        (self.remote / '.ssh-audit').rmdir()
        (self.remote / '.ssh-audit').write_text('blocked')
        result = self.run_script('doctor', 'web')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('FAILED web', result.stdout)

    def test_hardened_ssh_options_reach_ssh_and_scp(self):
        hardened = ['StrictHostKeyChecking=yes', 'ForwardAgent=no', 'ForwardX11=no',
                    'ClearAllForwardings=yes', 'PermitLocalCommand=no', 'Tunnel=no',
                    'ControlMaster=no', 'ControlPath=none', 'ControlPersist=no']
        result = self.run_script('web', 'true')
        self.assertEqual(result.returncode, 0, result.stderr)
        args = (self.remote / 'ssh-args').read_text().splitlines()
        for option in hardened:
            self.assertIn(option, args)
        (self.root / 'source').write_text('data')
        result = self.run_script('scp', 'source', 'web:target')
        self.assertEqual(result.returncode, 0, result.stderr)
        args = (self.remote / 'scp-args').read_text().splitlines()
        for option in hardened:
            self.assertIn(option, args)

    def test_writable_or_symlinked_config_is_rejected_before_connection(self):
        self.conf.chmod(0o666)
        result = self.run_script('web', 'true')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('not group/world-writable', result.stderr)
        self.conf.chmod(0o600)
        link = self.root / 'hosts-link.conf'
        link.symlink_to(self.conf)
        result = self.run_script('web', 'true', SSH_HOSTS_CONF=str(link))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('not a symlink', result.stderr)
        groups = self.root / 'groups.conf'
        groups.write_text('production web\n')
        groups.chmod(0o620)
        result = self.run_script('groups', SSH_HOST_GROUPS_CONF=str(groups))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('not group/world-writable', result.stderr)
        ssh_config = self.root / 'ssh_config'
        ssh_config.write_text('Host *\n')
        ssh_config.chmod(0o602)
        result = self.run_script('web', 'true', SSH_REMOTE_SSH_CONFIG=str(ssh_config))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('not group/world-writable', result.stderr)
        self.assertFalse((self.root / 'calls').exists())

    def test_audit_logs_redact_common_secret_shapes(self):
        command = ("echo password=hunter2 --token abc123 "
                   "'Authorization: Bearer xyz789' https://user:s3cret@example.com/ "
                   "API_KEY=\"quoted secret\"")
        result = self.run_script('web', command)
        self.assertEqual(result.returncode, 0, result.stderr)
        # Execution is untouched; only the recorded action is masked.
        self.assertIn('hunter2', result.stdout)
        for content in (self.logs(), self.logs(remote=True)):
            for secret in ('hunter2', 'abc123', 'xyz789', 's3cret', 'quoted secret'):
                self.assertNotIn(secret, content)
            self.assertIn('[REDACTED]', content)

    def test_symlink_audit_directories_are_rejected(self):
        elsewhere = self.root / 'elsewhere'
        elsewhere.mkdir()
        link = self.root / 'log-link'
        link.symlink_to(elsewhere, target_is_directory=True)
        result = self.run_script('web', 'true', SSH_AUDIT_LOG_DIR=str(link))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('symlink audit directory', result.stderr)
        self.assertFalse((self.root / 'calls').exists())
        (self.remote / '.ssh-audit').symlink_to(elsewhere, target_is_directory=True)
        result = self.run_script('web', 'touch SHOULD_NOT_RUN')
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.remote / 'SHOULD_NOT_RUN').exists())
        self.assertEqual(list(elsewhere.iterdir()), [])

    def test_trailing_slash_does_not_bypass_symlink_audit_directory_guard(self):
        elsewhere = self.root / 'elsewhere'
        elsewhere.mkdir()
        link = self.root / 'log-link'
        link.symlink_to(elsewhere, target_is_directory=True)
        for suffix in ('/', '/.', '//', '/./'):
            with self.subTest(suffix=suffix):
                result = self.run_script('web', 'true', SSH_AUDIT_LOG_DIR=str(link) + suffix)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('symlink audit directory', result.stderr)
                self.assertFalse((self.root / 'calls').exists())
                self.assertEqual(list(elsewhere.iterdir()), [])

    def test_trailing_slash_does_not_bypass_doctor_or_prune_symlink_guard(self):
        elsewhere = self.root / 'elsewhere'
        elsewhere.mkdir()
        link = self.root / 'log-link'
        link.symlink_to(elsewhere, target_is_directory=True)
        for args in (('doctor',), ('doctor', 'web'), ('prune',), ('prune', '--apply')):
            with self.subTest(args=args):
                result = self.run_script(*args, SSH_AUDIT_LOG_DIR=str(link) + '/')
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('symlink audit directory', result.stderr)
                self.assertEqual(list(elsewhere.iterdir()), [])

    def test_parallel_limit_separate_output_status_and_no_stdin(self):
        # Each command holds a directory lock: exceeding two concurrent jobs fails.
        self.conf.write_text('a host admin\nb host admin\nc host admin\nd host admin\n')
        command = "slot=; for n in 1 2; do if mkdir slot$n 2>/dev/null; then slot=slot$n; break; fi; done; " \
                  "[ -n \"$slot\" ] || exit 91; trap 'rmdir \"$slot\"' EXIT; " \
                  "sleep 0.2; if read -r input; then exit 92; fi; echo output; echo error >&2; exit 7"
        result = self.run_script('--jobs', '2', 'all', command, stdin='not forwarded\n')
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(result.stdout.count('output'), 4)
        self.assertEqual(result.stderr.count('error'), 4)
        self.assertEqual(result.stdout.count('exit 7'), 4)
        headers = [line for line in result.stdout.splitlines() if line.startswith('===')]
        self.assertEqual(headers, [f'=== {alias} (host) ===' for alias in 'abcd'])
        self.assertFalse(list(self.remote.glob('slot*')))

    def test_signal_download_cleanup(self):
        self.executable('ssh', '''#!/usr/bin/env bash
while [[ "${1:-}" == -o || "${1:-}" == -F ]]; do shift 2; done
shift
if [[ "$*" == "base64 <"* ]]; then printf cGFydGlhbA==; sleep 30; else exit 0; fi
''')
        destination = self.root / 'existing'
        destination.write_text('keep')
        process = subprocess.Popen(['bash', str(SCRIPT), 'scp', 'web:file', 'existing'], cwd=self.root,
                                   env=self.env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        try:
            deadline = time.monotonic() + 5
            while not list(self.root.glob('*.ssh-remote.*')) and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertTrue(list(self.root.glob('*.ssh-remote.*')))
            os.killpg(process.pid, signal.SIGTERM)
            process.wait(timeout=5)
            self.assertNotEqual(process.returncode, 0)
            self.assertEqual(destination.read_text(), 'keep')
            self.assertFalse(list(self.root.glob('*.ssh-remote.*')))
        finally:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()

    def test_parallel_cancellation_reaps_connections(self):
        self.executable('ssh', '''#!/usr/bin/env bash
printf '%s\\n' "$$" >> "$TEST_REMOTE/connection-pids"
exec sleep 30
''')
        process = subprocess.Popen(['bash', str(SCRIPT), '--jobs', '2', 'all', 'true'], cwd=self.root,
                                   env=dict(self.env, TMPDIR=str(self.root)), stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL)
        try:
            path = self.remote / 'connection-pids'
            deadline = time.monotonic() + 5
            while (not path.exists() or len(path.read_text().splitlines()) < 2) and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertTrue(path.exists())
            self.assertEqual(len(path.read_text().splitlines()), 2)
            process.terminate()
            process.wait(timeout=5)
            self.assertEqual(process.returncode, 143)
            for pid in path.read_text().splitlines():
                with self.assertRaises(ProcessLookupError):
                    os.kill(int(pid), 0)
            self.assertFalse(list(self.root.glob('tmp.*')))
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
            path = self.remote / 'connection-pids'
            if path.exists():
                for pid in path.read_text().splitlines():
                    try:
                        os.kill(int(pid), signal.SIGKILL)
                    except ProcessLookupError:
                        pass

    def test_audit_creation_preserves_command_umask(self):
        result = self.run_script('web', 'umask')
        expected = subprocess.run(['bash', '-c', 'umask'], capture_output=True, text=True).stdout
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, expected)

    def test_transfer_json_and_temporary_audit_connection_cleanup(self):
        (self.root / 'source').write_text('data')
        result = self.run_script('--audit-format', 'json', 'scp', 'source', 'web:target', TMPDIR=str(self.root))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(list(self.root.glob('tmp.*')))
        local = [json.loads(line) for p in (self.root / 'logs').rglob('*.jsonl') for line in p.read_text().splitlines()]
        remote = [json.loads(line) for p in (self.remote / '.ssh-audit').rglob('*.jsonl') for line in p.read_text().splitlines()]
        self.assertEqual([r['event'] for r in local], ['start', 'finish'])
        self.assertEqual([r['event'] for r in remote], ['finish'])
        self.assertEqual(local[-1]['exit_status'], 0)
        self.assertEqual(remote[-1]['run_id'], local[-1]['run_id'])


class PruneTests(WrapperHarness):
    def audit_dir(self, remote=False):
        base = self.remote / '.ssh-audit' if remote else self.root / 'logs' / 'web-127.0.0.1'
        base.mkdir(parents=True, exist_ok=True)
        return base

    def audit_log(self, stamp, remote=False, suffix='.log'):
        path = self.audit_dir(remote) / f'{stamp}{suffix}'
        path.write_text(f'record {stamp}\n')
        return path

    def test_dry_run_reports_without_touching_files(self):
        old = self.audit_log(days_ago(200))
        recent = self.audit_log(days_ago(10))
        result = self.run_script('prune')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('mode=dry-run', result.stdout)
        self.assertIn(f'would compress {old} ({old.stat().st_size} bytes)', result.stdout)
        self.assertNotIn(str(recent), result.stdout)
        self.assertTrue(old.exists())
        self.assertFalse(Path(f'{old}.gz').exists())
        self.assertEqual(sorted(p.name for p in self.audit_dir().iterdir()),
                         sorted([old.name, recent.name]))

    def test_apply_compresses_closed_days_and_keeps_the_active_day(self):
        old = self.audit_log(days_ago(200))
        old_json = self.audit_log(days_ago(200), suffix='.jsonl')
        recent = self.audit_log(days_ago(10))
        today = self.audit_log(days_ago(0))
        result = self.run_script('prune', '--apply')
        self.assertEqual(result.returncode, 0, result.stderr)
        for source in (old, old_json):
            archive = Path(f'{source}.gz')
            self.assertFalse(source.exists())
            self.assertTrue(archive.exists())
            self.assertEqual(stat.S_IMODE(archive.stat().st_mode), 0o600)
            self.assertEqual(subprocess.run(['gzip', '-dc', str(archive)], capture_output=True,
                                            text=True).stdout, f'record {source.stem}\n')
        for kept in (recent, today):
            self.assertTrue(kept.exists())
            self.assertFalse(Path(f'{kept}.gz').exists())
        self.assertIn('compressed=2', result.stdout)
        self.assertFalse(list(self.audit_dir().glob('*.prune.*')))

    def test_source_removal_failure_is_reported_without_losing_records(self):
        for remote in (False, True):
            with self.subTest(remote=remote):
                old = self.audit_log(days_ago(200), remote=remote)
                other = self.audit_log(days_ago(199), remote=remote)
                self.executable('rm', '''#!/usr/bin/env bash
for argument in "$@"; do
  if [[ "$argument" == "$TEST_REMOVE_FAILURE" ]]; then exit 1; fi
done
exec /bin/rm "$@"
''')
                result = self.run_script('prune', '--apply',
                                         *(['--remote', 'web'] if remote else []),
                                         TEST_REMOVE_FAILURE=str(old))
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn('compressed=1', result.stdout)
                self.assertIn('failed=1', result.stdout)
                self.assertIn(f'error: could not remove archived source: {old}', result.stderr)
                self.assertNotIn(f'compressed {old} ->', result.stdout)
                self.assertTrue(old.exists())
                self.assertFalse(other.exists())
                archive = Path(f'{old}.gz')
                restored = subprocess.run(['gzip', '-dc', str(archive)],
                                          capture_output=True, text=True, check=True)
                self.assertEqual(restored.stdout, old.read_text())
                self.assertFalse(list(self.audit_dir(remote).glob('*.prune.*')))

    def test_rerun_removes_source_left_by_failed_removal(self):
        old = self.audit_log(days_ago(201))
        self.executable('rm', '''#!/usr/bin/env bash
for argument in "$@"; do
  if [[ "$argument" == "$TEST_REMOVE_FAILURE" ]]; then exit 1; fi
done
exec /bin/rm "$@"
''')
        first = self.run_script('prune', '--apply', TEST_REMOVE_FAILURE=str(old))
        self.assertNotEqual(first.returncode, 0, first.stdout + first.stderr)
        self.assertTrue(old.exists())
        self.assertTrue(Path(f'{old}.gz').exists())
        second = self.run_script('prune', '--apply')
        self.assertEqual(second.returncode, 0, second.stdout + second.stderr)
        self.assertFalse(old.exists())
        self.assertIn('removed duplicate source of verified archive', second.stdout)

    def test_existing_archive_is_left_alone_and_rerun_is_idempotent(self):
        old = self.audit_log(days_ago(200))
        self.run_script('prune', '--apply')
        archive = Path(f'{old}.gz')
        # A pre-existing archive whose contents do NOT match the source must
        # never be used as a licence to delete the source, and must not be
        # overwritten by a rerun.
        edited = gzip.compress(b'content from an unrelated run\n')
        archive.write_bytes(edited)
        again = self.audit_log(days_ago(200))
        result = self.run_script('prune', '--apply')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(archive.read_bytes(), edited)
        self.assertTrue(again.exists())
        self.assertIn('skip existing archive', result.stdout)

    def test_symlinks_and_unrelated_files_are_skipped(self):
        target = self.root / 'outside.log'
        target.write_text('do not compress\n')
        link = self.audit_dir() / f'{days_ago(200)}.log'
        link.symlink_to(target)
        notes = self.audit_dir() / 'notes.txt'
        notes.write_text('keep\n')
        result = self.run_script('prune', '--apply')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f'skip symlink: {link}', result.stdout)
        self.assertTrue(link.is_symlink())
        self.assertEqual(target.read_text(), 'do not compress\n')
        self.assertEqual(notes.read_text(), 'keep\n')
        self.assertFalse(Path(f'{link}.gz').exists())

    def test_remote_scope_prunes_the_remote_audit_directory_only(self):
        remote_old = self.audit_log(days_ago(200), remote=True)
        remote_today = self.audit_log(days_ago(0), remote=True)
        local_old = self.audit_log(days_ago(200))
        result = self.run_script('prune', '--apply', '--remote', 'web')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('scope=remote', result.stdout)
        self.assertTrue(Path(f'{remote_old}.gz').exists())
        self.assertFalse(remote_old.exists())
        self.assertTrue(remote_today.exists())
        self.assertTrue(local_old.exists())
        self.assertIn('compressed=1', result.stdout)
        self.assertIn('ssh', (self.root / 'calls').read_text())

    def test_remote_prune_preserves_explicit_audit_format(self):
        for audit_format, suffix in [('json', '.jsonl'), ('text', '.log')]:
            with self.subTest(audit_format=audit_format):
                result = self.run_script('--audit-format', audit_format, 'prune',
                                         '--remote', 'all', SSH_AUDIT_FORMAT='text')
                self.assertEqual(result.returncode, 0, result.stderr)
                for folder in (self.root / 'logs', self.remote / '.ssh-audit'):
                    paths = list(folder.rglob(f'*{suffix}'))
                    self.assertEqual(len(paths), 2 if folder.name == 'logs' else 1)
                    if audit_format == 'json':
                        records = [json.loads(line) for path in paths
                                   for line in path.read_text().splitlines()]
                        self.assertEqual([record['event'] for record in records],
                                         ['start', 'finish', 'start', 'finish'])
                        self.assertTrue(all(record['exit_status'] == 0
                                            for record in records if record['event'] == 'finish'))
                        self.assertFalse(list(folder.rglob('*.log')))

    def test_remote_all_visits_every_host(self):
        # SSH forwards stdin; an unredirected child would drain the host list.
        self.audit_log(days_ago(200), remote=True)
        result = self.run_script('prune', '--apply', '--remote', 'all')
        self.assertEqual(result.returncode, 0, result.stderr)
        headers = [line for line in result.stdout.splitlines() if line.startswith('===')]
        self.assertEqual(headers, ['=== db (::1) ===', '=== web (127.0.0.1) ==='])
        self.assertEqual((self.root / 'calls').read_text().count('ssh'), 2)

    def test_unreachable_host_warns_but_does_not_fail_the_run(self):
        self.run_script('prune', '--apply')  # materialize a local audit directory
        self.executable('ssh', '#!/usr/bin/env bash\nexit 255\n')
        result = self.run_script('prune', '--apply', '--remote', 'all')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr.count('unreachable or unauthenticated'), 2)

    def test_remote_command_error_fails_the_run(self):
        # Any host status other than SSH's 255 must fail the run.
        self.executable('ssh', '''#!/usr/bin/env bash
while [[ "${1:-}" == -o || "${1:-}" == -F ]]; do shift 2; done
shift
export HOME="$TEST_REMOTE"
printf '%s' "$(cat)" | bash -c "$*"
exit 3
''')
        result = self.run_script('prune', '--apply', '--remote', 'web')
        self.assertEqual(result.returncode, 3, result.stdout + result.stderr)

    def test_invalid_arguments_are_rejected_without_compressing(self):
        old = self.audit_log(days_ago(200))
        for args in [('--days', '0'), ('--days', 'abc'), ('--days',), ('--remote',),
                     ('--unknown',), ('--days', '5', 'extra')]:
            with self.subTest(args=args):
                result = self.run_script('prune', '--apply', *args)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('Error:', result.stderr)
                self.assertTrue(old.exists())
                self.assertFalse(Path(f'{old}.gz').exists())


class CommandRegressionTests(WrapperHarness):
    def test_interactive_restores_terminal_after_forced_kill(self):
        import pty
        import termios
        master, slave = pty.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)
        before = termios.tcgetattr(slave)
        self.executable('ssh', '''#!/bin/bash
trap '' TERM
stty raw -echo || exit 1
printf '%s' "$$" > "$TEST_REMOTE/pid"
exec sleep 30
''')
        result = subprocess.run(['bash', str(SCRIPT), '--interactive', '--timeout', '1', 'web', 'true'],
                                cwd=self.root, env=self.env, stdin=slave, stdout=slave,
                                stderr=subprocess.PIPE, timeout=12, start_new_session=True)
        self.assertEqual(result.returncode, 137, result.stderr)
        with self.assertRaises(ProcessLookupError):
            os.kill(int((self.remote / 'pid').read_text()), 0)
        self.assertEqual(termios.tcgetattr(slave), before)

    def test_revision_invalid_requests(self):
        for args in [('web', 'printf', '%s', 'two words'), ('prune', '--remote', ''),
                     ('prune', '--remote', 'web', '--local'), ('prune', '--local', '--remote', 'web'),
                     ('prune', '--remote', 'web', '--remote', 'db'), ('--interactive', 'web', 'true'),
                     ('--interactive', '--tty', 'web', 'true'), ('--timeout', '0', 'web', 'true')]:
            with self.subTest(args=args):
                self.assertNotEqual(self.run_script(*args).returncode, 0)
                self.assertFalse((self.root / 'calls').exists())

    def old_log(self):
        folder = self.root / 'logs' / 'web-127.0.0.1'
        folder.mkdir(parents=True)
        old = folder / f'{days_ago(200)}.log'
        old.write_text('original')
        return old

    def test_revision_archive_competing_publication(self):
        old = self.old_log()
        archive = Path(str(old) + '.gz')
        self.executable('gzip', '''#!/bin/bash
if [[ $1 == -9 ]]; then printf competing > "$OTHER"; fi
exec /usr/bin/gzip "$@"
''')
        result = self.run_script('prune', '--apply', OTHER=str(archive))
        self.assertEqual(archive.read_bytes(), b'competing')
        self.assertTrue(old.exists())
        self.assertNotEqual(result.returncode, 0)

    def test_revision_directory_lock(self):
        import fcntl
        old = self.old_log()
        fd = os.open(old.parent, os.O_RDONLY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            result = self.run_script('prune', '--apply')
            self.assertNotEqual(result.returncode, 0)
            self.assertTrue(old.exists())
        finally:
            os.close(fd)

    def test_revision_json_large(self):
        command = ': #' + ('a"\\&雪\t' * 3000) + '\n\n'
        start = time.monotonic()
        result = self.run_script('--audit-format', 'json', 'web', command)
        self.assertEqual(result.returncode, 0, result.stderr)
        records = [json.loads(line) for p in self.remote.rglob('*.jsonl') for line in p.read_text().splitlines()]
        self.assertEqual([r['action'] for r in records], [command, command])
        self.assertLess(time.monotonic() - start, 6)

    def test_revision_rolling(self):
        if subprocess.call(['bash','-c','((BASH_VERSINFO[0]*100+BASH_VERSINFO[1]>=501))']):
            self.skipTest('wait -p needs Bash 5.1')
        self.conf.write_text('a first admin\nb second admin\nc third admin\n')
        self.executable('ssh', '''#!/bin/bash
case "${@: -2:1}" in
  admin@first) for ((i=0;i<100;i++)); do [[ -f $TEST_REMOTE/third ]] && exit 0; sleep .02; done; exit 9 ;;
  admin@third) touch "$TEST_REMOTE/third" ;;
esac
''')
        result = self.run_script('--jobs', '2', 'all', 'true')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == '__main__':
    unittest.main()