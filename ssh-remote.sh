#!/usr/bin/env bash
# Audit-logged SSH commands and single-file transfers. Requires Bash 4.4+.
# Remote command strings deliberately expand locally through sq() before SSH.
# shellcheck disable=SC2029
set -euo pipefail

usage() {
  cat <<'HELP'
Usage: ssh-remote.sh [--tty|--interactive] [--timeout SEC] [--jobs N] [--audit-format text|json] <alias|all|@group> "<command>"
       ssh-remote.sh hosts
       ssh-remote.sh groups
       ssh-remote.sh doctor [alias|all|@group]
       ssh-remote.sh prune [--days N] [--apply] [--remote <alias|all|@group>]
       ssh-remote.sh scp <local> <alias>:<remote> (or reverse)
       ssh-remote.sh --help

Options precede the subcommand. Parallel commands have no stdin; sequential
commands share stdin. JSON selects JSON Lines audit files, not command output.
--tty allocates a remote pseudo-terminal for a single host (forces ssh -tt, so
it works without a local tty). Consequences: output gains CRLF line endings and
stderr is merged into stdout. stdin is /dev/null (direct /dev/tty reads can still
block) — [ -t 1 ] and [ -t 2 ] are true, [ -t 0 ] is false; pass data as files or
base64 instead of on stdin. Pagers are set to cat because a pager on an
allocated terminal blocks on keystrokes that never arrive. TERM follows the
local value unless it is dumb/unset, then xterm-256color; override with
SSH_TTY_TERM. Both logs tag these commands with [tty].
--interactive forwards a local terminal to one explicit command on one host.
Ctrl-C goes to the remote terminal: an interrupted command returns 255 locally
and may leave no remote finish record. Logs tag it with [interactive].
--timeout SEC bounds each local command connection (1-999999 seconds; default
300 for --tty, 1800 for --interactive, otherwise unlimited). Not for subcommands.
Connection settings: SSH_CONNECT_TIMEOUT (10), SSH_KEEPALIVE_INTERVAL (15),
SSH_KEEPALIVE_COUNT (3), SSH_REMOTE_SSH_CONFIG (optional OpenSSH config).
Host keys must already be trusted; agent/X11/port forwarding is always off.
Config files must be owned by you or root and not group/world-writable.
Prune compresses audit logs older than --days (90) and never deletes an archive;
without --apply it only reports. --remote prunes ~/.ssh-audit on the hosts.
HELP
}
JOBS=1
TTY_MODE=0
TTY_FLAG=
DEADLINE=
AUDIT_FORMAT=${SSH_AUDIT_FORMAT:-text}
while [[ ${1:-} == --* ]]; do
  case "$1" in
    --help) usage; exit 0 ;;
    --tty|--interactive)
      [[ -z $TTY_FLAG ]] || { echo 'Error: Select one terminal mode' >&2; exit 1; }
      TTY_FLAG=$1
      if [[ $1 == --tty ]]; then TTY_MODE=1; else TTY_MODE=2; fi
      shift ;;
    --timeout)
      [[ -z $DEADLINE && ${2:-} =~ ^[1-9][0-9]{0,5}$ ]] || { echo 'Error: Specify one timeout (1-999999 seconds)' >&2; exit 1; }
      DEADLINE=$2; shift 2 ;;
    --jobs|--audit-format)
      [[ $# -ge 2 ]] || { usage >&2; exit 1; }
      if [[ $1 == --jobs ]]; then JOBS=$2; else AUDIT_FORMAT=$2; fi
      shift 2 ;;
    --) shift; break ;;
    *) printf 'Error: Unknown option: %s\n' "$1" >&2; exit 1 ;;
  esac
done
[[ $JOBS =~ ^[1-9][0-9]{0,3}$ ]] || { echo 'Error: jobs must be 1–9999' >&2; exit 1; }
[[ $AUDIT_FORMAT == text || $AUDIT_FORMAT == json ]] || { echo 'Error: audit format must be text or json' >&2; exit 1; }
(( BASH_VERSINFO[0] > 4 || (BASH_VERSINFO[0] == 4 && BASH_VERSINFO[1] >= 4) )) || { echo 'Error: Bash 4.4+ required' >&2; exit 1; }
CONNECT_TIMEOUT=${SSH_CONNECT_TIMEOUT:-10}
KEEPALIVE_INTERVAL=${SSH_KEEPALIVE_INTERVAL:-15}
KEEPALIVE_COUNT=${SSH_KEEPALIVE_COUNT:-3}
for value in "$CONNECT_TIMEOUT" "$KEEPALIVE_INTERVAL" "$KEEPALIVE_COUNT"; do
  [[ $value =~ ^[1-9][0-9]{0,5}$ ]] || { echo 'Error: connection settings must be positive integers' >&2; exit 1; }
done
# A pseudo-terminal is meaningful only for one command that keeps its own stream:
# parallel runs replay captured output with stdin on /dev/null, and the scp, prune,
# doctor, hosts and groups subcommands never execute a remote command at all.
require_not_tty() {
  (( TTY_MODE )) || return 0
  printf 'Error: %s cannot be combined with %s\n' "$TTY_FLAG" "$1" >&2
  exit 1
}
SSH_OPTIONS=()
if [[ -n $DEADLINE ]]; then
  case ${1:-} in hosts|groups|doctor|prune|scp) echo 'Error: --timeout requires a command' >&2; exit 1 ;; esac
fi
if (( TTY_MODE )); then
  SSH_OPTIONS+=(-tt)
  if (( TTY_MODE == 2 )); then
    [[ -t 0 && -t 1 && $JOBS == 1 ]] || { echo 'Error: --interactive requires a local terminal and one job' >&2; exit 1; }
    DEADLINE=${DEADLINE:-1800}
  else
    DEADLINE=${DEADLINE:-300}
  fi
fi
# Config files decide where commands run, so refuse ones another account can
# rewrite: regular file, no symlink, owned by the caller or root, and not
# group/world-writable. A root-owned /etc config stays usable read-only.
check_config_file() {
  local path=$1 owner mode
  [[ -f $path && ! -L $path ]] || {
    printf 'Error: Config must be a regular file, not a symlink: %s\n' "$path" >&2; return 1; }
  read -r owner mode < <(stat -c '%u %a' -- "$path") || return 1
  [[ $owner =~ ^[0-9]+$ && $mode =~ ^[0-9]+$ ]] || return 1
  if [[ $owner != "$EUID" && $owner != 0 ]] || (( (8#$mode & 8#022) != 0 )); then
    printf 'Error: Config must be owned by you or root and not group/world-writable (chmod 600): %s\n' "$path" >&2
    return 1
  fi
}
# Command-line options outrank any SSH config file, so pin the session shape
# here: verified host keys, and no agent, X11, port, local-command forwarding,
# or connection multiplexing sneaking in from ~/.ssh/config. Multiplexing is
# pinned off (ControlPath=none): an existing ControlMaster socket established
# by the user's own ssh would otherwise be reused, so the host key this
# invocation demands would never be checked. Using an agent to authenticate
# still works; forwarding it to the remote host does not.
SSH_OPTIONS+=(-o BatchMode=yes -o StrictHostKeyChecking=yes
  -o ForwardAgent=no -o ForwardX11=no -o ClearAllForwardings=yes
  -o PermitLocalCommand=no -o Tunnel=no
  -o ControlMaster=no -o ControlPath=none -o ControlPersist=no
  -o "ConnectTimeout=$CONNECT_TIMEOUT"
  -o "ServerAliveInterval=$KEEPALIVE_INTERVAL" -o "ServerAliveCountMax=$KEEPALIVE_COUNT")
# Use -o, not scp -T (which disables filename checks).
# Terminal modes quiet ssh's own stderr chatter (such as "Connection to host
# closed.") without hiding connection or authentication errors.
if (( TTY_MODE )); then SSH_OPTIONS+=(-o EscapeChar=none -o LogLevel=ERROR); else SSH_OPTIONS+=(-o RequestTTY=no); fi
if [[ -n ${SSH_REMOTE_SSH_CONFIG:-} ]]; then
  check_config_file "$SSH_REMOTE_SSH_CONFIG" || exit 1
  SSH_OPTIONS+=(-F "$SSH_REMOTE_SSH_CONFIG")
fi
# ssh forwards the local TERM for the allocated terminal; an inherited dumb
# value makes curses tools refuse to start, so replace it unless asked not to.
SSH_ENV=()
if (( TTY_MODE )); then
  case ${TERM:-} in ''|dumb|unknown) default_term=xterm-256color ;; *) default_term=$TERM ;; esac
  SSH_ENV+=("TERM=${SSH_TTY_TERM:-$default_term}")
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONF_FILE="${SSH_HOSTS_CONF:-$SCRIPT_DIR/ssh-hosts.conf}"
if [[ ! -e "$CONF_FILE" ]]; then
  printf 'Error: Host config not found at %s\n' "$CONF_FILE" >&2
  exit 1
fi
check_config_file "$CONF_FILE" || exit 1

declare -A HOST_IP=() USER_MAP=()
line=0
while read -r alias ip user extra || [[ -n "$alias" ]]; do
  line=$((line + 1))
  [[ -z "$alias" || "$alias" == \#* ]] && continue
  if [[ ! "$alias" =~ ^[a-z0-9_-]+$ || "$alias" == all || "$alias" == hosts || "$alias" == scp || "$alias" == groups || "$alias" == doctor || "$alias" == prune ||
        ! "$ip" =~ ^[a-zA-Z0-9:][a-zA-Z0-9.:%_-]*$ ||
        ! "$user" =~ ^[a-zA-Z_][a-zA-Z0-9_.-]*\$?$ || -n "$extra" ]]; then
    printf 'Error: Invalid host entry at %s:%s (expected alias host user)\n' "$CONF_FILE" "$line" >&2
    exit 1
  fi
  if [[ -n "${HOST_IP[$alias]+x}" ]]; then
    printf 'Error: Duplicate host alias at %s:%s\n' "$CONF_FILE" "$line" >&2
    exit 1
  fi
  HOST_IP["$alias"]="$ip"
  USER_MAP["$alias"]="$user"
done < "$CONF_FILE"
if [[ ${#HOST_IP[@]} -eq 0 ]]; then
  printf 'Error: No hosts defined in %s\n' "$CONF_FILE" >&2
  exit 1
fi

# Groups live separately so existing three-field host files remain valid.
declare -A GROUP_MAP=()
GROUP_FILE=${SSH_HOST_GROUPS_CONF:-$SCRIPT_DIR/ssh-groups.conf}
if [[ -e $GROUP_FILE || -L $GROUP_FILE ]]; then
  check_config_file "$GROUP_FILE" || exit 1
  line=0
  while read -r group members || [[ -n $group ]]; do
    line=$((line + 1))
    [[ -z $group || $group == \#* ]] && continue
    if [[ ! $group =~ ^[a-z0-9_-]+$ || -z $members || -n ${GROUP_MAP[$group]+x} ]]; then
      printf 'Error: Invalid or duplicate group at %s:%s\n' "$GROUP_FILE" "$line" >&2; exit 1
    fi
    read -r -a group_hosts <<< "$members"
    for member in "${group_hosts[@]}"; do
      [[ $member =~ ^[a-z0-9_-]+$ && -n ${HOST_IP[$member]+x} ]] || { printf 'Error: Unknown group member at %s:%s: %s\n' "$GROUP_FILE" "$line" "$member" >&2; exit 1; }
    done
    GROUP_MAP[$group]=$members
  done < "$GROUP_FILE"
elif [[ -n ${SSH_HOST_GROUPS_CONF:-} ]]; then
  printf 'Error: Group config not found at %s\n' "$GROUP_FILE" >&2; exit 1
fi
select_hosts() {
  local target=$1
  case "$target" in
    all) printf '%s\n' "${!HOST_IP[@]}" | sort ;;
    @*)
      [[ -n ${target#@} && -n ${GROUP_MAP[${target#@}]+x} ]] || { printf 'Error: Unknown group: %s\n' "$target" >&2; return 1; }
      local -a members
      read -r -a members <<< "${GROUP_MAP[${target#@}]}"
      printf '%s\n' "${members[@]}" | sort -u ;;
    *)
      [[ -n $target && -n ${HOST_IP[$target]+x} ]] || { printf 'Error: Unknown host: %s\n' "$target" >&2; return 1; }
      printf '%s\n' "$target" ;;
  esac
}

LOCAL_LOG_DIR="${SSH_AUDIT_LOG_DIR:-$HOME/.ssh-audit-logs}"
# The operator label is evidence, so it comes from the account running the
# wrapper. There is deliberately no environment override to sign another name.
AUDIT_USER="$(whoami)"
# Quote each argument for the login shell used by ssh (which joins arguments).
sq() { printf "'%s'" "${1//\'/\'\\\'\'}"; }
# Trailing slashes and "/." components resolve through a symlink, so [[ -L ]]
# would see a plain directory. Drop that syntax before testing the path.
strip_dir_syntax() {
  local path=$1
  while [[ $path == */ || $path == */. ]]; do
    if [[ $path == */ ]]; then path=${path%/}; else path=${path%/.}; fi
  done
  printf '%s' "${path:-/}"
}
# Keep ordinary commands readable; escape control characters into one log line.
log_text() {
  if [[ "$1" == *[[:cntrl:]]* ]]; then printf '%q' "$1"; else printf '%s' "$1"; fi
}
# Mask common credential shapes before an action reaches either audit log.
# Best-effort only: a secret in an unrecognized shape still lands in the log,
# so commands should keep secrets out of argv regardless. Execution is
# unaffected; only the recorded action is masked.
redact_with() {
  local pattern=$1 suffix_group=${2:-0} out='' rest=$REDACT_TEXT match
  while [[ $rest =~ $pattern ]]; do
    match=${BASH_REMATCH[0]}
    out+=${rest%%"$match"*}${BASH_REMATCH[1]}'[REDACTED]'
    if (( suffix_group )); then out+=${BASH_REMATCH[$suffix_group]}; fi
    rest=${rest#*"$match"}
  done
  REDACT_TEXT=$out$rest
}
redact_action() {
  local REDACT_TEXT=$1
  local dquote='"[^"]*"' squote="'[^']*'"
  local value="($dquote|$squote|[^[:space:];&|]+)"
  local keyword='(password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|authorization)'
  shopt -s nocasematch
  redact_with '(://[^/@[:space:]]+:)[^/@[:space:]]+(@)' 2
  redact_with "(bearer[[:space:]]+)[A-Za-z0-9._~+/=-]+"
  redact_with "([A-Za-z0-9_.-]*${keyword}[A-Za-z0-9_.-]*[[:space:]]*[:=][[:space:]]*)$value"
  redact_with "(--[A-Za-z0-9-]*${keyword}[A-Za-z0-9-]*[[:space:]]+)$value"
  printf '%s' "$REDACT_TEXT"
}
# Pure Bash JSON escaping keeps remote logging independent of Python/jq.
json_string() {
  # No byte-by-byte Bash substring scans. A here-string adds one final LF;
  # awk emits separators only between records, preserving original trailing LFs.
  if [[ $1 != *[[:cntrl:]\"\\]* ]]; then printf '"%s"' "$1"; return; fi
  LC_ALL=C awk '
    BEGIN {
      for (i=1; i<32; i++) escape[sprintf("%c",i)] = sprintf("\\u%04x",i)
      escape["\""] = "\\\""; escape["\\"] = "\\\\"
      printf "\""
    }
    NR > 1 { printf "\\n" }
    {
      for (i=1; i<=length($0); i++) {
        c = substr($0,i,1)
        printf "%s", (c in escape ? escape[c] : c)
      }
    }
    END { printf "\"" }
  ' <<< "$1"
}
audit_write() (
  umask 077
  local directory=$1 action=$2 event=$3 status=$4 started=$5 host=$6
  local logfile timestamp finished duration record
  # Sentinel preserves trailing newlines removed by command substitution.
  action=$(redact_action "$action"; printf '.')
  action=${action%.}
  case ${TTY_MODE:-0} in
    1) action="[tty] $action" ;;
    2) action="[interactive] $action" ;;
  esac
  [[ ! -L $(strip_dir_syntax "$directory") ]] || { echo 'Error: Refusing symlink audit directory' >&2; return 1; }
  mkdir -p -- "$directory" || return
  chmod 700 -- "$directory" || return
  logfile="$directory/$(date +%Y-%m-%d)"
  if [[ $AUDIT_FORMAT == json ]]; then logfile+=.jsonl; else logfile+=.log; fi
  [[ ! -L $logfile ]] || { echo 'Error: Refusing symlink audit file' >&2; return 1; }
  touch -- "$logfile" && chmod 600 -- "$logfile" || return
  timestamp=$(date -u '+%Y-%m-%dT%H:%M:%SZ')
  finished=$(date +%s)
  duration=$((finished - started))
  if [[ $AUDIT_FORMAT == json ]]; then
    local field quoted
    local -a fields=()
    for field in "$timestamp" "$RUN_ID" "$AUDIT_USER" "$host" "$event" "$action"; do
      quoted=$(json_string "$field") || return 1
      fields+=("$quoted")
    done
    record=$(printf '{"timestamp":%s,"run_id":%s,"operator":%s,"host":%s,"event":%s,"action":%s,"started_at":%s,"finished_at":%s,"duration_seconds":%s,"exit_status":%s}' \
      "${fields[@]}" \
      "$started" "$([[ $event == finish ]] && printf '%s' "$finished" || printf null)" \
      "$([[ $event == finish ]] && printf '%s' "$duration" || printf null)" "$status") || return
  else
    record="[$timestamp] $(log_text "$AUDIT_USER"): $(log_text "$action") [run=$RUN_ID event=$event exit=$status duration=${duration}s]"
  fi
  printf '%s\n' "$record" >> "$logfile"
)
RUN_ID="$(date -u '+%Y%m%dT%H%M%SZ')-$$-$RANDOM"
# This value appears unescaped in text metadata; prevent forged records.
[[ $RUN_ID =~ ^[a-zA-Z0-9_.-]+$ ]] || { echo 'Error: Invalid run ID' >&2; exit 1; }
log_local() (
  umask 077
  local host=$1 action=$2 event=${3:-start} status=${4:-null} started=${5:-$SECONDS_STARTED}
  [[ ! -L $(strip_dir_syntax "$LOCAL_LOG_DIR") ]] || { echo 'Error: Refusing symlink audit directory' >&2; return 1; }
  mkdir -p -- "$LOCAL_LOG_DIR" && chmod 700 -- "$LOCAL_LOG_DIR" || return
  audit_write "$LOCAL_LOG_DIR/$host-${HOST_IP[$host]}" "$action" "$event" "$status" "$started" "$host"
)
SECONDS_STARTED=$(date +%s)

# Send the wrapper as a quoted command, leaving SSH stdin for the user's command.
REMOTE_WRAPPER="$(declare -f log_text redact_with redact_action json_string strip_dir_syntax audit_write)
$(cat <<'REMOTE'
set -euo pipefail
# A sentinel preserves trailing newlines removed by command substitution.
decoded=$(printf '%s' "$1" | base64 -d || exit; printf '.')
decoded=${decoded%.}
AUDIT_USER=$2
mode=$3
RUN_ID=$4
AUDIT_FORMAT=$5
host=$6
event=$7
status=$8
started=$9
tty=${10:-0}
TTY_MODE=$tty
if [[ $tty == 2 && ( ! -t 0 || ! -t 1 || ! -t 2 ) ]]; then echo "Error: No remote PTY" >&2; exit 1; fi
if [[ $mode == execute ]]; then started=$(date +%s); fi
if [[ $mode == execute && $tty == 1 ]]; then
  # A pager would block the allocated terminal waiting for a keystroke that the
  # caller cannot send, so keep pageable output on stdout instead.
  PAGER=cat SYSTEMD_PAGER=cat GIT_PAGER=cat MANPAGER=cat
  export PAGER SYSTEMD_PAGER GIT_PAGER MANPAGER
fi
audit_write "$HOME/.ssh-audit" "$decoded" "$event" "$status" "$started" "$host"
if [[ $mode == execute ]]; then
  status=0
  if [[ $tty == 1 ]]; then
    # A pseudo-terminal never delivers end-of-file, so a command that reads stdin
    # would block forever waiting for a keystroke no caller can send. Keep the
    # terminal on stdout/stderr and hand the command /dev/null on stdin.
    bash -c "$decoded" </dev/null || status=$?
  else
    bash -c "$decoded" || status=$?
  fi
  action=$decoded
  if [[ $status -ne 0 ]]; then action="FAILED (exit $status): $action"; fi
  audit_write "$HOME/.ssh-audit" "$action" finish "$status" "$started" "$host" || echo 'Warning: Could not write remote command result' >&2
  exit "$status"
fi
REMOTE
)"
remote_audit() {
  local host=$1 action=$2 mode=$3 event=${4:-start} status=${5:-null} started=${6:-$SECONDS_STARTED}
  local encoded destination payload connection
  encoded=$(printf '%s' "$action" | base64 | tr -d '\n') || return
  destination="${USER_MAP[$host]}@${HOST_IP[$host]}"
  payload="bash -c $(sq "$REMOTE_WRAPPER") -- $(sq "$encoded") $(sq "$AUDIT_USER") $(sq "$mode") $(sq "$RUN_ID") $(sq "$AUDIT_FORMAT") $(sq "$host") $(sq "$event") $(sq "$status") $(sq "$started") $(sq "$TTY_MODE")"
  local -a runner=(env "${SSH_ENV[@]}")
  # Foreground mode keeps SSH in the terminal process group for input and resize.
  if [[ -n $DEADLINE && $mode == execute ]]; then
    runner+=(timeout --foreground --kill-after=5 "$DEADLINE")
  fi
  runner+=(ssh "${SSH_OPTIONS[@]}" "$destination" "$payload")
  if (( TTY_MODE == 1 )); then
    "${runner[@]}" </dev/null &
  else
    "${runner[@]}" <&0 &
  fi
  connection=$!
  trap 'trap "" INT TERM HUP; kill "$connection" 2>/dev/null || true; wait "$connection" 2>/dev/null || true' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  trap 'exit 129' HUP
  local status=0
  wait "$connection" || status=$?
  trap - EXIT INT TERM HUP
  return "$status"
}

# Only host:path is remote. ./name:part and /path/name:part are local paths.
resolve_scp_host() {
  local path="$1" host="${1%%:*}"
  if [[ "$path" == *:* && "$host" != */* ]]; then
    if [[ -z "$host" || -z "${HOST_IP[$host]+x}" || -z "${path#*:}" ]]; then
      printf 'Error: Invalid or unknown transfer endpoint: %s\n' "$path" >&2
      return 1
    fi
    printf '%s' "$host"
  fi
}
build_scp_path() {
  local path="$1" host="$2" ip
  if [[ -n "$host" ]]; then
    ip="${HOST_IP[$host]}"
    [[ "$ip" != *:* ]] || ip="[$ip]"
    printf '%s@%s:%s' "${USER_MAP[$host]}" "$ip" "${path#*:}"
  elif [[ "$path" == /* || "$path" == ./* ]]; then
    printf '%s' "$path"
  else
    printf './%s' "$path"
  fi
}
base64_upload() {
  local source="$1" host="$2" destination="$3" wrapper size
  if [[ ! -f "$source" || ! -r "$source" ]]; then
    printf 'Error: Upload source must be a readable regular file: %s\n' "$source" >&2
    return 1
  fi
  size=$(wc -c < "$source") || return
  wrapper=$(cat <<'REMOTE'
set -euo pipefail
destination=$1
if [[ -d "$destination" ]]; then destination=${destination%/}/$2; fi
[[ ! -d $destination ]] || { echo 'Error: Destination is a directory' >&2; exit 1; }
# Stage in the same directory, so interrupted transfers leave the target intact.
temporary=$(mktemp -- "${destination}.ssh-remote.XXXXXX")
trap 'rm -f -- "$temporary"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
base64 -d > "$temporary"
[[ $(wc -c < "$temporary") -eq "$3" ]] || { echo "Error: Incomplete upload" >&2; exit 1; }
mv -fT -- "$temporary" "$destination"
REMOTE
)
  base64 < "$source" | ssh "${SSH_OPTIONS[@]}" "${USER_MAP[$host]}@${HOST_IP[$host]}" \
    "bash -c $(sq "$wrapper") -- $(sq "$destination") $(sq "${source##*/}") $(sq "$size")"
}
base64_download() (
  local host="$1" source="$2" destination="$3" temporary status=0
  if [[ -d "$destination" ]]; then destination="${destination%/}/${source##*/}"; fi
  [[ ! -d $destination ]] || { echo 'Error: Destination is a directory' >&2; return 1; }
  temporary=$(mktemp -- "${destination}.ssh-remote.XXXXXX") || return
  trap 'rm -f -- "$temporary"' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  ssh "${SSH_OPTIONS[@]}" "${USER_MAP[$host]}@${HOST_IP[$host]}" \
    "base64 < $(sq "$source")" | base64 -d > "$temporary" || status=$?
  if [[ "$status" -eq 0 ]]; then mv -fT -- "$temporary" "$destination" || status=$?; fi
  rm -f -- "$temporary"
  return "$status"
)

if [[ ${1:-} == groups && $# -eq 1 ]]; then
  require_not_tty groups
  for group in "${!GROUP_MAP[@]}"; do printf '%s %s\n' "$group" "${GROUP_MAP[$group]}"; done | sort
  exit 0
fi
if [[ ${1:-} == doctor ]]; then
  require_not_tty doctor
  [[ $# -le 2 ]] || { usage >&2; exit 1; }
  status=0
  for dependency in bash ssh scp base64 gzip date mktemp chmod touch mv wc awk flock ln cmp timeout sort tr cat grep rm env stat; do
    if ! command -v "$dependency" >/dev/null; then printf 'MISSING %s\n' "$dependency"; status=1; fi
  done
  [[ $status -eq 0 ]] || exit "$status"
  (( BASH_VERSINFO[0] > 4 || (BASH_VERSINFO[0] == 4 && BASH_VERSINFO[1] >= 4) )) || { echo 'Bash 4.4+ required'; exit 1; }
  [[ $(printf dGVzdA== | base64 -d) == test ]] || { echo 'Error: base64 -d required' >&2; exit 1; }
  [[ $(mv --help) == *--no-target-directory* ]] || { echo 'Error: GNU mv (-T) required' >&2; exit 1; }
  printf 'OK local dependencies and configuration\n'
  [[ ! -L $(strip_dir_syntax "$LOCAL_LOG_DIR") ]] || { echo 'Error: Refusing symlink audit directory' >&2; exit 1; }
  mkdir -p -- "$LOCAL_LOG_DIR" && chmod 700 -- "$LOCAL_LOG_DIR" || exit 1
  probe=$(mktemp "$LOCAL_LOG_DIR/.doctor.XXXXXX") || exit 1
  rm -f -- "$probe"
  selected=$(select_hosts "${2:-all}") || exit 1
  while IFS= read -r host; do
    # Remote shell expands these variables, not the local shell.
    # shellcheck disable=SC2016
    diagnostic='set -euo pipefail
(( BASH_VERSINFO[0] > 4 || (BASH_VERSINFO[0] == 4 && BASH_VERSINFO[1] >= 4) ))
for dependency in base64 gzip date mktemp chmod touch mv wc awk flock ln cmp; do command -v "$dependency" >/dev/null; done
[[ $(printf dGVzdA== | base64 -d) == test ]]
[[ $(mv --help) == *--no-target-directory* ]]
umask 077
[[ ! -L "$HOME/.ssh-audit" ]]
mkdir -p "$HOME/.ssh-audit"
chmod 700 "$HOME/.ssh-audit"
probe=$(mktemp "$HOME/.ssh-audit/.doctor.XXXXXX")
rm -f -- "$probe"'
    if ssh "${SSH_OPTIONS[@]}" "${USER_MAP[$host]}@${HOST_IP[$host]}" "bash -c $(sq "$diagnostic")" </dev/null; then
      printf 'OK %s: authentication, Bash, utilities, audit directory\n' "$host"
    else printf 'FAILED %s: remote diagnostics\n' "$host"; status=1; fi
  done <<< "$selected"
  exit "$status"
fi

if [[ "${1:-}" == hosts && $# -eq 1 ]]; then
  require_not_tty hosts
  printf '%-20s %-18s %-15s\n' ALIAS HOST USER
  for alias in "${!HOST_IP[@]}"; do
    printf '%-20s %-18s %-15s\n' "$alias" "${HOST_IP[$alias]}" "${USER_MAP[$alias]}"
  done | sort
  exit 0
fi

if [[ "${1:-}" == prune ]]; then
  require_not_tty prune
  PRUNE_DAYS=90
  PRUNE_APPLY=0
  PRUNE_REMOTE=''
  scope=''
  shift
  while [[ $# -gt 0 ]]; do
    case $1 in
      --days|--remote)
        [[ $# -ge 2 ]] || { printf 'Error: %s requires a value\n' "$1" >&2; exit 1; }
        if [[ $1 == --days ]]; then
          PRUNE_DAYS=$2
        else
          [[ -z $scope && -n $2 ]] || { echo 'Error: Specify one nonempty prune scope' >&2; exit 1; }
          scope=remote; PRUNE_REMOTE=$2
        fi
        shift 2 ;;
      --apply) PRUNE_APPLY=1; shift ;;
      --local) [[ -z $scope ]] || { echo 'Error: Specify one prune scope' >&2; exit 1; }; scope=local; shift ;;
      --help|-h) usage; exit 0 ;;
      *) printf 'Error: Unknown prune option: %s\n' "$1" >&2; exit 1 ;;
    esac
  done
  [[ $PRUNE_DAYS =~ ^[1-9][0-9]{0,3}$ ]] || { echo 'Error: --days must be 1-9999' >&2; exit 1; }
  # Compare dates as integers: locale-independent, and ISO names keep the order.
  cutoff=$(date -d "$PRUNE_DAYS days ago" +%F) || exit 1
  [[ $cutoff =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] || { echo 'Error: Could not compute cutoff date' >&2; exit 1; }
  cutoff_number=${cutoff//-/}
  printf 'prune: cutoff %s (days=%s mode=%s scope=%s)\n' "$cutoff" "$PRUNE_DAYS" \
    "$([[ $PRUNE_APPLY -eq 1 ]] && printf apply || printf dry-run)" \
    "$([[ -n $PRUNE_REMOTE ]] && printf remote || printf local)"
  if [[ -n $PRUNE_REMOTE ]]; then
    select_hosts "$PRUNE_REMOTE" >/dev/null || exit 1
  fi
  # Compress closed audit logs in place. An archive is created and verified
  # before its source is removed, so a failed compression never loses a record.
  # Never deletes archives. Kept self-contained: shipped to hosts with declare -f.
  prune_dir() (
    local dir=$1 cutoff_num=$2 apply=$3
    local file base stamp today size newsize new temporary
    local count=0 skipped=0 failed=0 before=0 after=0
    [[ ! -L $(strip_dir_syntax "$dir") ]] || { printf 'Error: Refusing symlink audit directory: %s\n' "$dir" >&2; return 1; }
    if [[ $apply == 1 ]]; then
      exec 9< "$dir" || return 1
      flock -n 9 || { printf 'Error: Cannot lock %s for pruning\n' "$dir" >&2; return 1; }
    fi
    today=$(date +%F) || return 1
    today=${today//-/}
    [[ $today =~ ^[0-9]{8}$ ]] || { echo 'Error: Unexpected remote date format' >&2; return 1; }
    for file in "$dir"/*.log "$dir"/*.jsonl; do
      [[ -e $file || -L $file ]] || continue
      if [[ -L $file ]]; then
        printf 'skip symlink: %s\n' "$file"
        skipped=$((skipped + 1))
        continue
      fi
      [[ -f $file && -r $file ]] || continue
      base=${file##*/}
      stamp=${base%.*}
      [[ $stamp =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] || continue
      stamp=${stamp//-/}
      [[ $stamp -lt $cutoff_num ]] || continue
      # The day file still being appended to always survives, even if a host
      # clock disagrees with the machine that computed the cutoff.
      [[ $stamp -ne $today ]] || continue
      new=$file.gz
      size=$(wc -c < "$file") || { failed=$((failed + 1)); continue; }
      if [[ -e $new || -L $new ]]; then
        # A previous run archived this file but could not remove the source
        # (the residual duplicate case). When the archive is intact AND its
        # decompressed bytes match the source, finish the removal; otherwise
        # keep both rather than risk deleting an unarchived record.
        if [[ $apply -eq 1 && -f $new && ! -L $new ]] && gzip -t -- "$new" 2>/dev/null \
           && gzip -dc -- "$new" | cmp -s - "$file"; then
          if rm -f -- "$file"; then
            newsize=$(wc -c < "$new") || newsize=0
            printf 'removed duplicate source of verified archive: %s\n' "$file"
            count=$((count + 1))
            before=$((before + size))
            after=$((after + newsize))
            continue
          fi
          printf 'error: could not remove archived source: %s\n' "$file" >&2
          failed=$((failed + 1))
          continue
        fi
        printf 'skip existing archive: %s\n' "$new"
        skipped=$((skipped + 1))
        continue
      fi
      if [[ $apply -ne 1 ]]; then
        printf 'would compress %s (%s bytes)\n' "$file" "$size"
        count=$((count + 1))
        before=$((before + size))
        continue
      fi
      temporary=$(mktemp -- "${file}.prune.XXXXXX") || { failed=$((failed + 1)); continue; }
      if ! gzip -9 -c -- "$file" > "$temporary" || ! gzip -t -- "$temporary"; then
        printf 'error: archive failed verification: %s\n' "$file" >&2
        rm -f -- "$temporary"
        failed=$((failed + 1))
        continue
      fi
      if ! chmod 600 -- "$temporary" || ! ln -T -- "$temporary" "$new"; then
        rm -f -- "$temporary"
        failed=$((failed + 1))
        continue
      fi
      if ! rm -f -- "$temporary" || ! rm -f -- "$file"; then
        printf 'error: could not remove archived source: %s\n' "$file" >&2
        failed=$((failed + 1))
        continue
      fi
      newsize=$(wc -c < "$new") || newsize=0
      printf 'compressed %s -> %s (%s -> %s bytes)\n' "$file" "$new" "$size" "$newsize"
      count=$((count + 1))
      before=$((before + size))
      after=$((after + newsize))
    done
    if [[ $apply -eq 1 ]]; then
      printf 'summary %s: compressed=%s before=%sB after=%sB skipped=%s failed=%s\n' \
        "$dir" "$count" "$before" "$after" "$skipped" "$failed"
    else
      printf 'summary %s (dry run): candidates=%s bytes=%sB skipped=%s failed=%s\n' \
        "$dir" "$count" "$before" "$skipped" "$failed"
    fi
    [[ $failed -eq 0 ]]
  )
  status=0
  if [[ -n $PRUNE_REMOTE ]]; then
    remote_prune="$(declare -f strip_dir_syntax prune_dir)"$'\n'"prune_dir \"\$HOME/.ssh-audit\" $cutoff_number $PRUNE_APPLY"
    while IFS= read -r host; do
      printf '=== %s (%s) ===\n' "$host" "${HOST_IP[$host]}"
      host_status=0
      # stdin from /dev/null: SSH forwards stdin, and would otherwise drain the
      # host list feeding this loop and silently stop after the first host.
      bash "${BASH_SOURCE[0]}" --audit-format "$AUDIT_FORMAT" "$host" "$remote_prune" </dev/null || host_status=$?
      # 255 is SSH's own connection/auth failure. An asleep laptop is a warning,
      # not a retention failure; an actual remote error still fails the run.
      if [[ $host_status -eq 255 ]]; then
        printf 'warning: %s unreachable or unauthenticated (ssh exit 255), skipped\n' "$host" >&2
      elif [[ $host_status -ne 0 ]]; then
        status=$host_status
      fi
    done < <(select_hosts "$PRUNE_REMOTE")
    exit "$status"
  fi
  if [[ -L $(strip_dir_syntax "$LOCAL_LOG_DIR") ]]; then
    printf 'Error: Refusing symlink audit directory: %s\n' "$LOCAL_LOG_DIR" >&2
    exit 1
  fi
  if [[ ! -d $LOCAL_LOG_DIR ]]; then
    printf 'No local audit directory at %s\n' "$LOCAL_LOG_DIR"
    exit 0
  fi
  found=0
  for directory in "$LOCAL_LOG_DIR"/*/; do
    [[ -d $directory ]] || continue
    if [[ -L $(strip_dir_syntax "$directory") ]]; then
      printf 'skip symlink: %s\n' "$directory"
      continue
    fi
    found=1
    prune_dir "${directory%/}" "$cutoff_number" "$PRUNE_APPLY" || status=1
  done
  [[ $found -eq 1 ]] || printf 'No host directories under %s\n' "$LOCAL_LOG_DIR"
  exit "$status"
fi

if [[ "${1:-}" == scp ]]; then
  require_not_tty scp
  if [[ $# -ne 3 ]]; then
    printf 'Usage: ssh-remote.sh scp <local> <alias>:<remote> (or reverse)\n' >&2
    exit 1
  fi
  SRC="$2" DST="$3"
  UPLOAD_HOST=$(resolve_scp_host "$DST")
  DOWNLOAD_HOST=$(resolve_scp_host "$SRC")
  if [[ -n "$UPLOAD_HOST" && -n "$DOWNLOAD_HOST" || -z "$UPLOAD_HOST" && -z "$DOWNLOAD_HOST" ]]; then
    printf 'Error: Transfers require exactly one configured remote endpoint and one local path\n' >&2
    exit 1
  fi
  HOST_ALIAS="${UPLOAD_HOST:-$DOWNLOAD_HOST}"
  RESOLVED_SRC=$(build_scp_path "$SRC" "$DOWNLOAD_HOST")
  RESOLVED_DST=$(build_scp_path "$DST" "$UPLOAD_HOST")
  ACTION_DESC="scp $SRC -> $DST"
  log_local "$HOST_ALIAS" "$ACTION_DESC"
  EXIT_CODE=0
  SCP_ERR_FILE=$(mktemp)
  trap 'rm -f -- "$SCP_ERR_FILE"' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  scp "${SSH_OPTIONS[@]}" "$RESOLVED_SRC" "$RESOLVED_DST" 2>"$SCP_ERR_FILE" || EXIT_CODE=$?
  # Retry only a definite missing SFTP subsystem, not generic connection errors.
  if [[ $EXIT_CODE -ne 0 ]] && grep -qi 'subsystem request failed' "$SCP_ERR_FILE"; then
    printf 'scp: SFTP unavailable on %s; trying base64 transfer\n' "$HOST_ALIAS" >&2
    EXIT_CODE=0
    ACTION_DESC="$ACTION_DESC (base64 fallback)"
    if [[ -n "$UPLOAD_HOST" ]]; then
      base64_upload "$RESOLVED_SRC" "$HOST_ALIAS" "${DST#*:}" || EXIT_CODE=$?
    else
      base64_download "$HOST_ALIAS" "${SRC#*:}" "$RESOLVED_DST" || EXIT_CODE=$?
    fi
  elif [[ -s "$SCP_ERR_FILE" ]]; then
    cat "$SCP_ERR_FILE" >&2
  fi
  if [[ $EXIT_CODE -ne 0 ]]; then ACTION_DESC="FAILED (exit $EXIT_CODE): $ACTION_DESC"; fi
  log_local "$HOST_ALIAS" "$ACTION_DESC" finish "$EXIT_CODE" || printf 'Warning: Could not log transfer result locally\n' >&2
  (remote_audit "$HOST_ALIAS" "$ACTION_DESC" log finish "$EXIT_CODE") </dev/null || \
    printf 'Warning: Could not write remote transfer audit on %s\n' "$HOST_ALIAS" >&2
  exit "$EXIT_CODE"
fi

if [[ $# -ne 2 ]]; then
  echo "Error: Pass one target and one quoted command" >&2
  usage >&2
  exit 1
fi
ALIAS="$1"; shift
CMD="$1"
if [[ -z "$CMD" ]]; then
  printf 'Error: No command specified\n' >&2
  exit 1
fi
selected=$(select_hosts "$ALIAS") || exit 1
run_command() {
  local host=$1 action="${USER_MAP[$1]}@${HOST_IP[$1]}: $CMD" status=0 started connection
  started=$(date +%s)
  log_local "$host" "$action" start null "$started" || return 1
  # A force-killed SSH client cannot undo raw mode. Restore the caller's
  # terminal only after the client has stopped, including during cancellation.
  local saved_tty=''
  if (( TTY_MODE == 2 )); then saved_tty=$(stty -g) || return 1; fi
  restore_terminal() {
    if [[ -n $saved_tty ]]; then
      stty "$saved_tty" || echo 'Warning: Could not restore local terminal' >&2
    fi
  }
  remote_audit "$host" "$CMD" execute start null "$started" <&0 &
  connection=$!
  trap 'trap "" INT TERM HUP; kill "$connection" 2>/dev/null || true; wait "$connection" 2>/dev/null || true; restore_terminal' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  trap 'exit 129' HUP
  wait "$connection" || status=$?
  restore_terminal
  trap - EXIT INT TERM HUP
  if [[ $status -ne 0 ]]; then action="FAILED (exit $status): $action"; fi
  log_local "$host" "$action" finish "$status" "$started" || echo 'Warning: Could not log command result locally' >&2
  return "$status"
}
if [[ $ALIAS != all && $ALIAS != @* ]]; then
  run_command "$ALIAS"
  exit $?
fi
require_not_tty 'parallel host selection (all or @group)'
mapfile -t targets <<< "$selected"
declare -A results=() pids=()
ALL_EXIT=0
if [[ $JOBS -eq 1 ]]; then
  for host in "${targets[@]}"; do
    printf '=== %s (%s) ===\n' "$host" "${HOST_IP[$host]}"
    status=0
    run_command "$host" || status=$?
    results[$host]=$status
  done
else
  output_dir=$(mktemp -d)
  # Invoked by the EXIT trap.
  # shellcheck disable=SC2329,SC2317
  cleanup_parallel() {
    local pid
    for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
    for pid in "${pids[@]}"; do wait "$pid" 2>/dev/null || true; done
    rm -rf -- "$output_dir"
  }
  trap cleanup_parallel EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  # wait -p identifies the completed worker on Bash 5.1+. On older Bash
  # wait for the oldest outstanding worker instead of requiring a new runtime.
  declare -A by_pid=()
  next=0
  while (( next < ${#targets[@]} || ${#pids[@]} )); do
    while (( next < ${#targets[@]} && ${#pids[@]} < JOBS )); do
      host=${targets[next++]}
      run_command "$host" </dev/null >"$output_dir/$host.out" 2>"$output_dir/$host.err" &
      pid=$!
      pids[$host]=$pid
      by_pid[$pid]=$host
    done
    status=0
    done_pid=''
    if (( BASH_VERSINFO[0]*100 + BASH_VERSINFO[1] >= 501 )); then
      wait -n -p done_pid "${pids[@]}" || status=$?
    fi
    if [[ -z ${done_pid:-} ]]; then
      # Also covers already completed children that wait -n did not select.
      for host in "${targets[@]}"; do
        [[ -n ${pids[$host]:-} ]] || continue
        done_pid=${pids[$host]}
        status=0
        wait "$done_pid" || status=$?
        break
      done
    fi
    host=${by_pid[$done_pid]}
    results[$host]=$status
    unset 'pids[$host]' 'by_pid[$done_pid]'
  done
  for host in "${targets[@]}"; do
    printf '=== %s (%s) ===\n' "$host" "${HOST_IP[$host]}"
    cat "$output_dir/$host.out"
    cat "$output_dir/$host.err" >&2
  done
fi
printf '\nHost summary (run %s):\n' "$RUN_ID"
for host in "${targets[@]}"; do
  printf '%-20s exit %s\n' "$host" "${results[$host]}"
  [[ ${results[$host]} -eq 0 ]] || ALL_EXIT=1
done
exit "$ALL_EXIT"