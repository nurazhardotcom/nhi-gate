#!/usr/bin/env bash
# scripts/sandbox-run.sh --- launch a command inside a narrow bubblewrap sandbox.
#
# Defaults: read-only /usr + /etc, private /tmp and /run, an empty $HOME,
# a read-write bind of the current directory only, no inherited environment,
# and no ambient SSH agent/socket.  --offline also unshares the network.
#
# Usage:
#   scripts/sandbox-run.sh [--offline] [--dry-run] [--ro DIR]... [--rw DIR]...
#                          [--] COMMAND [ARG...]
set -euo pipefail

usage() {
  sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'
}

offline=0
dry_run=0
ro_dirs=()
rw_dirs=()
cmd=()

while [ "$#" -gt 0 ]; do
  case "$1" in
    --offline) offline=1; shift ;;
    --dry-run) dry_run=1; shift ;;
    --ro) [ "$#" -ge 2 ] || { echo "--ro needs a directory" >&2; exit 2; }
          ro_dirs+=("$2"); shift 2 ;;
    --rw) [ "$#" -ge 2 ] || { echo "--rw needs a directory" >&2; exit 2; }
          rw_dirs+=("$2"); shift 2 ;;
    -h|--help) usage; exit 0 ;;
    --) shift; cmd=("$@"); break ;;
    *) cmd=("$@"); break ;;
  esac
done

if [ "${#cmd[@]}" -eq 0 ]; then
  echo "no command given (use -- COMMAND [ARG...])" >&2
  usage >&2
  exit 2
fi

bwrap_bin="${BWRAP:-$(command -v bwrap || true)}"
if [ -z "$bwrap_bin" ]; then
  echo "bwrap not found; install bubblewrap" >&2
  exit 127
fi

pwd_dir="$(pwd -P)"
home_dir="${HOME:-/tmp}"

argv=(
  "$bwrap_bin"
  --die-with-parent
  --new-session
  --unshare-pid
  --unshare-ipc
  --unshare-uts
  --cap-drop ALL
  --ro-bind /usr /usr
  --ro-bind /etc /etc
  --symlink usr/bin /bin
  --symlink usr/lib /lib
  --symlink usr/lib64 /lib64
  --proc /proc
  --dev /dev
  --tmpfs /tmp
  --tmpfs /run
  --tmpfs "$home_dir"
  --chdir "$pwd_dir"
)

# The current directory is the only writable workspace.  Do not re-bind / or
# /usr, and do not bind a path already covered by a read-only bind.
case "$pwd_dir" in
  /|/usr|/usr/*|/etc|/etc/*) ;;
  *) argv+=(--bind "$pwd_dir" "$pwd_dir") ;;
esac

for dir in "${ro_dirs[@]:-}"; do
  [ -n "$dir" ] || continue
  [ -e "$dir" ] || { echo "missing --ro path: $dir" >&2; exit 2; }
  argv+=(--ro-bind "$dir" "$dir")
done
for dir in "${rw_dirs[@]:-}"; do
  [ -n "$dir" ] || continue
  [ -e "$dir" ] || { echo "missing --rw path: $dir" >&2; exit 2; }
  argv+=(--bind "$dir" "$dir")
done

if [ "$offline" -eq 1 ]; then
  argv+=(--unshare-net)
fi

argv+=(
  --clearenv
  --setenv PATH /usr/bin:/bin
  --setenv HOME "$home_dir"
  --setenv USER "${USER:-nobody}"
  --setenv LOGNAME "${USER:-nobody}"
  --setenv TERM "${TERM:-dumb}"
  --setenv LANG "${LANG:-C.UTF-8}"
  --setenv TMPDIR /tmp
  --
  "${cmd[@]}"
)

if [ "$dry_run" -eq 1 ]; then
  printf '%q\n' "${argv[@]}"
  exit 0
fi

exec "${argv[@]}"
