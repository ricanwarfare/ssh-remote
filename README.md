# ssh-remote

SSH wrapper for remote host management with private local and remote audit logs,
host groups, diagnostics, and bounded parallel commands.

## Requirements

- Bash 4.4+ locally and on remote hosts, with a POSIX-compatible remote login shell.
- OpenSSH `ssh` and `scp` locally.
- Unix utilities including `base64` with `-d` support, `gzip`, `date`, `mktemp`, and
  GNU `mv` with `-T` support locally and remotely. `-T` prevents destination
  directory races during fallback replacement. Install GNU coreutils where these
  are unavailable. `gzip` is only needed for `prune`. Applying prune also requires
  `flock` on directories, `cmp`, GNU `ln -T` and hard-link support. JSON uses
  `awk` for escaping. Terminal modes and `--timeout` require GNU `timeout` locally.
  `--interactive` also uses local `stty` to restore terminal settings on exit.
- GNU `stat` locally, to verify config file ownership and permissions.
- SSH key authentication and trusted host keys configured beforehand. Connections
  use `BatchMode=yes` and `StrictHostKeyChecking=yes`; authentication does not
  prompt, and an unknown or changed host key fails the connection. Agent, X11,
  port, tunnel, and local-command forwarding are always disabled, whatever the
  SSH config says; using an agent to authenticate still works.

## Setup

```bash
git clone https://github.com/ricanwarfare/ssh-remote.git
cd ssh-remote
cp ssh-hosts.conf.example ssh-hosts.conf
chmod 600 ssh-hosts.conf
```

Edit `ssh-hosts.conf` with exactly three whitespace-separated fields per entry:

```text
# alias  host  username
web01    10.0.1.10       admin
db01     db.example.org postgres
ipv6     2001:db8::10    deploy
```

Blank lines and full-line comments are ignored. Aliases may contain lowercase
letters, digits, underscores, and hyphens. `all`, `hosts`, `groups`, `doctor`, `prune`, and
`scp` are reserved. Duplicate aliases, missing fields, and extra fields are
rejected with a line number. Use unbracketed IPv6 addresses; the wrapper adds
brackets for SCP. The private config file is ignored by Git. Because the config
decides where commands run, the wrapper refuses a host, group, or SSH config
file that is a symlink, is owned by someone other than you or root, or is
group/world-writable. A root-owned `/etc/ssh-hosts.conf` therefore works
read-only; a personal config wants `chmod 600`.

Override its location with `SSH_HOSTS_CONF`:

```bash
SSH_HOSTS_CONF=/etc/ssh-hosts.conf ./ssh-remote.sh hosts
```

## Commands

```bash
./ssh-remote.sh --help
./ssh-remote.sh hosts
./ssh-remote.sh web01 "uptime"
./ssh-remote.sh db01 "psql -c 'SELECT 1'"
./ssh-remote.sh all "hostname && uptime"
./ssh-remote.sh web01 "bash -s" < local-script.sh
./ssh-remote.sh --jobs 3 all "hostname && uptime"
./ssh-remote.sh --tty web01 "systemctl status nginx"   # command sees a terminal
./ssh-remote.sh prune                       # report logs older than 90 days
./ssh-remote.sh prune --apply               # compress them
./ssh-remote.sh prune --days 30 --apply --remote @production
```

Options precede the target or subcommand. Pass the remote shell command as one
quoted argument; extra arguments are rejected rather than joined. Commands run with `bash -c`. A single-host invocation returns
the remote exit status (or SSH's error status).

`all` visits aliases in sorted order, continues after failures, prints each host's
exit status in a final summary, and returns 1 if any host failed. The same run ID
links all records from an invocation. Sequential commands forward stdin; stdin
is shared and is not replayed for every host.

`--jobs N` runs up to N hosts concurrently (default 1; maximum 9999).
Bash 5.1+ refills slots as workers finish; older Bash waits for the oldest
outstanding worker. Output is replayed after all workers finish.
Each host's stdout and stderr are buffered in private temporary files, then
printed under its header in sorted order. Parallel commands receive `/dev/null`
as stdin. Output storage grows with command output. Interrupting a parallel run
cleans up its buffers and terminates active local SSH connections; disconnecting
SSH does not guarantee that a remote process has stopped. Completed hosts retain
their audit results; interrupted commands may have only a start record.

## Interactive terminal

```bash
./ssh-remote.sh --interactive web01 'top'
./ssh-remote.sh --timeout 90 --interactive web01 'read -rp "Label: " label; echo "$label"'
```

`--interactive` requires a terminal on local stdin and stdout and a single
alias and command. It forwards input, terminal size changes and control keys,
disables SSH escapes and keeps noninteractive SSH authentication
(`BatchMode=yes`). It does not grant privileges. Do not submit credentials via
an automation transcript. Both logs mark the launch `[interactive]`; neither
records keystrokes or subsequent commands inside an interactive shell.

Ctrl-C is not handled locally: it is forwarded through the terminal to the
remote command, and SSH reports 255 when that command ends by signal instead of
exiting. The local audit then records `FAILED (exit 255)`, the remote finish
record may be missing, and a remote process that ignores the interrupt or
outlives the session can keep running. Local terminal settings are still
restored. Exit 130 appears only when the wrapper itself receives SIGINT, as
with `--tty` started from a terminal.

`--timeout SEC` (1–999999) limits each local SSH command connection, including
setup. Defaults: 1800 seconds for interactive, 300 for `--tty`, otherwise no
deadline. Expiration normally returns 124; after five more seconds a forced
kill may return 137. These codes can also come from the command. Disconnecting
cannot guarantee remote descendants stop or that the remote finish record lands.
The option is not available for transfers, diagnostics, or pruning.

## Noninteractive terminal output

By default commands explicitly disable PTY allocation even with `RequestTTY force`, which is right for scripts and
for anything whose output you intend to parse. Some programs refuse to run, or
switch to a different mode, unless they see a terminal — `--tty` allocates one for
a single host:

```bash
./ssh-remote.sh --tty web01 "systemctl status nginx"
./ssh-remote.sh --tty web01 "top -bn1 | head -15"
```

It forces `ssh -tt`, so it works from a caller whose own stdin is a pipe. Five
consequences are deliberate, and each exists to stop a hang:

- **stdin is `/dev/null`.** Ordinary reads get EOF. A program opening
  `/dev/tty` directly can still wait until the deadline.
  `[ -t 1 ]` and `[ -t 2 ]` are true, `[ -t 0 ]` is false. Send data as a file or
  base64 instead of on stdin.
- **Pagers are set to `cat`** (`PAGER`, `SYSTEMD_PAGER`, `GIT_PAGER`, `MANPAGER`),
  for the same reason: a pager on an allocated terminal waits for input.
- **stderr merges into stdout,** as it does on any terminal.
- **Newlines come back as CRLF.** Strip `\r` before parsing.
- **ssh's own notices are quieted.** Terminal modes pass `LogLevel=ERROR`, which
  suppresses ssh's `Connection to <host> closed.` line on stderr while connection
  and authentication errors are still reported.

`TERM` follows the local value unless it is unset or `dumb`, in which case it
becomes `xterm-256color`; override with `SSH_TTY_TERM`. The window size is the
server default because the caller has no terminal to report one.

Both terminal modes are rejected for `all`, `@group`, `scp`, `prune`, `doctor`, `hosts` and
`groups`: parallel runs replay buffered output with stdin on `/dev/null`, and the
other subcommands never execute a remote command.

A terminal does **not** make `sudo` work. Password-prompting `sudo` fails either
way from a non-interactive caller; grant `NOPASSWD` for the specific commands
instead.

## Host groups

Create an optional `ssh-groups.conf`, or set `SSH_HOST_GROUPS_CONF` to its path:

```text
# group-name  alias [alias ...]
production web01 db01
webservers web01 ipv6
```

Every member must be a configured alias. Invalid members, empty groups, and
duplicate group names are rejected. Repeated members run once; groups do not nest.
The private groups file is ignored by Git; an example file is provided.

```bash
./ssh-remote.sh groups
./ssh-remote.sh @production "uptime"
./ssh-remote.sh --jobs 2 @webservers "hostname"
```

## Connection settings and diagnostics

All command, transfer, fallback, audit, and diagnostic SSH connections use:

| Environment variable | Default | Purpose |
| --- | --- | --- |
| `SSH_CONNECT_TIMEOUT` | `10` | Connection timeout in seconds |
| `SSH_KEEPALIVE_INTERVAL` | `15` | SSH server-alive interval in seconds |
| `SSH_KEEPALIVE_COUNT` | `3` | Missed keepalives before disconnecting |
| `SSH_REMOTE_SSH_CONFIG` | unset | Optional OpenSSH config passed with `-F` |
| `SSH_TTY_TERM` | local `TERM`, else `xterm-256color` | `TERM` sent for terminal modes |

Timeout and keepalive values must be positive integers. These settings detect
connection problems; they do not impose a wall-clock limit on a responsive remote
command. An OpenSSH config can supply ports, identity files, or jump hosts, but
it cannot re-enable forwarding or weaken host-key checking: the wrapper's
command-line options outrank it.

```bash
SSH_CONNECT_TIMEOUT=5 ./ssh-remote.sh web01 "uptime"
SSH_REMOTE_SSH_CONFIG=./my-ssh-config ./ssh-remote.sh web01 "uptime"
./ssh-remote.sh doctor
./ssh-remote.sh doctor web01
./ssh-remote.sh doctor @production
```

`doctor` validates the configuration and local dependencies, then checks each
selected host's authentication, Bash version, required utilities, base64 decoding,
GNU `mv` support, and audit-directory access. It creates or repairs private audit
directories and writes/removes temporary probe files. It returns 1 if a check
fails. With no target, it checks all hosts sequentially.

`--help` works without a host configuration.

## File transfers

```bash
./ssh-remote.sh scp ./report.txt web01:/tmp/report.txt
./ssh-remote.sh scp web01:/tmp/report.txt ./download.txt
```

Exactly one endpoint must be a configured `alias:path`; the other must be local.
Remote-to-remote transfers are unsupported. Prefix local filenames containing a
colon with `./` to distinguish them from remote endpoints.

Transfers try SCP first. If SCP reports `subsystem request failed`, the wrapper
retries using streamed base64 over SSH. Generic connection and permission failures
are reported without retrying. IPv6 SCP destinations are bracketed automatically.

The fallback supports individual regular files and existing destination
directories. It stages output beside the destination before replacing it; failed
downloads leave an existing local destination intact. Uploads verify the decoded
byte count before replacement. If the final filename is already a directory,
the transfer fails instead of placing a temporary filename inside it. Temporary
fallback files are cleaned up on normal exits and catchable interruption signals;
SIGKILL and machine failures cannot run cleanup traps.

Fallback files use `mktemp` permissions (normally 0600); ownership, permissions,
timestamps, and symlink behavior are not preserved as with SCP. Remote fallback
paths are literal: use absolute paths or paths relative to the login directory,
without `~` expansion or wildcards. Recursive transfers are unsupported.

## Audit logs

Local logs: `~/.ssh-audit-logs/<alias>-<host>/YYYY-MM-DD.log`

Remote logs: `~/.ssh-audit/YYYY-MM-DD.log`

```text
[2026-10-07T18:30:01Z] operator: admin@10.0.1.10: uptime [run=20261007T183001Z-1234-5678 event=start exit=null duration=0s]
[2026-10-07T18:30:02Z] operator: admin@10.0.1.10: uptime [run=20261007T183001Z-1234-5678 event=finish exit=0 duration=1s]
```

Terminal-mode runs prefix the action in both logs and both formats: `[tty] `
for `--tty` and `[interactive] ` for `--interactive`. Neither mode records
keystrokes or commands typed inside a remote shell.

Set `SSH_AUDIT_LOG_DIR` to override the local root. The operator label is the
account running the wrapper (`whoami`) and the run ID is generated per
invocation; neither has an environment override, so a caller cannot sign
another name or forge a run link. Audit directories are created with 0700
permissions and files with 0600; directories and the current file also have their
permissions repaired on use. Historical files are not automatically modified.
Symlink audit files and directories are rejected. The command's original umask
is preserved.

Common credential shapes in the recorded action — `password=…`, `--token …`,
`Authorization: Bearer …`, credentials in a URL — are masked as `[REDACTED]`
in both logs. This is best-effort: a secret in an unrecognized shape is still
recorded, so keep secrets out of command arguments regardless. Masking affects
only the log; the command itself runs exactly as given.

Timestamps are UTC; daily filenames use each machine's local date. Control
characters in text-log commands, paths, and operator labels are rendered using
Bash escaping so each entry occupies one line. Durations use whole seconds from
each machine's clock.

### JSON Lines

```bash
./ssh-remote.sh --audit-format json web01 "uptime"
SSH_AUDIT_FORMAT=json ./ssh-remote.sh --jobs 2 all "hostname"
```

JSON mode writes `YYYY-MM-DD.jsonl` instead of `.log`, on both machines. It changes
the audit format, not command stdout. Records contain `timestamp`, `run_id`,
`operator`, `host`, `event`, `action`, `started_at`, `finished_at`,
`duration_seconds`, and `exit_status`. Start records have null finish, duration,
and exit fields. Epoch times and exit statuses are JSON numbers. All strings are
escaped without requiring Python or jq on remote hosts.

Commands are logged locally before connecting and remotely before execution.
Failure to write either initial record prevents execution. Completion records are
written locally and remotely, including successful results and failed exit codes.
If completion logging fails, a warning preserves the command exit status. The
command is base64-encoded for transport, and wrapper arguments are quoted for the
remote shell. SSH provides transport security; base64 is only an encoding.

Transfers log an attempt and completion locally, then record completion remotely
through a separate audit connection. A failed remote transfer audit emits a
warning while preserving the transfer exit status. Input supplied through stdin
is not recorded.

These are operational records, not tamper-proof audit trails: the account running
commands can edit them, and anyone holding the SSH key can bypass the wrapper
entirely with plain `ssh`. The wrapper makes agent and operator activity
visible; it does not restrict what the key can do. For enforcement, pair it
with a dedicated low-privilege account and key per host, `authorized_keys`
restrictions, Tailscale SSH ACLs, or a system such as Teleport.

### Retention

Nothing expires on its own; `prune` bounds the growth explicitly.

```bash
./ssh-remote.sh prune                                   # dry run, 90 days, local
./ssh-remote.sh prune --days 30 --apply                 # compress local logs
./ssh-remote.sh prune --remote all --apply              # ~/.ssh-audit on every host
```

Files named `YYYY-MM-DD.log` and `YYYY-MM-DD.jsonl` dated before the cutoff are
compressed in place to `…gz`. The archive is written to a temporary file, verified
with `gzip -t`, and only then linked into place with the source removed, so a failed
or interrupted compression never loses a record; a leftover temporary file is named
`*.prune.*` and is safe to remove. The script never deletes an archive — removing
those stays a human decision. These logs compress roughly 10:1, and `zgrep` searches
them in place.

The current day's file is always skipped, even when a host clock disagrees with the
machine that computed the cutoff, because it is still being appended to. Symlinked
entries are skipped and reported. An existing `…gz` is never overwritten, so a
partially restored archive cannot be silently replaced. `--days` accepts 1-9999.
An apply run takes a nonblocking directory lock and fails if another pruner
holds it. Archive publication never replaces a competing file. Select at most
one scope; an empty remote selector is rejected. Without `--apply` no files are
compressed; remote dry runs still write normal audit records. `--remote` ships the same
logic to each selected host through the normal audited command path, so the prune
itself appears in both logs; `--local` is the default. With `--remote`, SSH's own
failure status (255: unreachable or unauthenticated) is a warning that continues
the run — an asleep laptop is not a retention failure — while any other non-zero
host status fails it.

## Development

```bash
python3 -m unittest discover -s tests -v
bash -n ssh-remote.sh
shellcheck ssh-remote.sh
```

Offline tests simulate SSH command parsing and use temporary directories; they
never connect to configured hosts. CI runs them with syntax checks and ShellCheck.

A second CI job runs opt-in tests against a disposable OpenSSH server bound only
to loopback, using temporary keys, pinned host keys, and a temporary remote home.
It covers actual command stdin/exit status, diagnostics, SFTP transfers, and
base64 fallback when SFTP is unavailable. To run it locally, install
`openssh-server` (including the SFTP server) and ensure `/run/sshd` exists on Linux:

```bash
SSH_REMOTE_REAL_TESTS=1 python3 -m unittest discover -s tests -p test_real_ssh.py -v
```

The opt-in tests launch their own server as the current user and never use the
project's private host configuration.

## License

MIT