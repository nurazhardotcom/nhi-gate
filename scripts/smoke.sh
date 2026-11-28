#!/usr/bin/env bash
# Live smoke test: start the loopback UI, hit every surface, stop it.
set -euo pipefail
cd "$(dirname "$0")/.."

port="$(shuf -i 20000-45000 -n 1)"
log="$(mktemp -t nhi-gate-smoke-XXXXXX.log)"
pid=""

cleanup() {
  if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  fi
  rm -f "$log"
}
trap cleanup EXIT

./scripts/run.sh serve --port "$port" >"$log" 2>&1 &
pid=$!

ready=0
for _ in $(seq 1 80); do
  if curl -fsS "http://127.0.0.1:$port/api/health" >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 0.1
done
if [ "$ready" -ne 1 ]; then
  echo "server did not become ready; log:" >&2
  cat "$log" >&2
  exit 1
fi

status_line="$(curl -fsS "http://127.0.0.1:$port/api/status")"
case "$status_line" in
  "[NHI: "*" Tokens Live | "*) ;;
  *) echo "unexpected status line: $status_line" >&2; exit 1 ;;
esac

curl -fsS "http://127.0.0.1:$port/" | grep -q 'id="summary"'
curl -fsS "http://127.0.0.1:$port/" | grep -q 'hx-post="/actions/clear-ssh"'
curl -fsS "http://127.0.0.1:$port/api/snapshot" | grep -q '"schema":"nhi-gate.snapshot/v1"'

static_bytes="$(curl -fsS "http://127.0.0.1:$port/static/htmx.min.js" | wc -c)"
if [ "$static_bytes" -lt 10000 ]; then
  echo "htmx asset too small: $static_bytes bytes" >&2
  exit 1
fi

code="$(curl -sS -o /dev/null -w '%{http_code}' -X POST \
  -d 'pid=999999' "http://127.0.0.1:$port/actions/kill")"
[ "$code" = "400" ] || { echo "unconfirmed kill returned $code" >&2; exit 1; }

code="$(curl -sS -o /dev/null -w '%{http_code}' -X POST \
  -d 'confirm=yes' "http://127.0.0.1:$port/actions/refresh")"
[ "$code" = "200" ] || { echo "refresh returned $code" >&2; exit 1; }

if command -v bwrap >/dev/null 2>&1; then
  ./scripts/sandbox-run.sh --dry-run -- /bin/echo hi | grep -q -- '--unshare-pid'
  ./scripts/sandbox-run.sh --dry-run -- /bin/echo hi | grep -q -- '--clearenv'
  ./scripts/sandbox-run.sh -- /bin/sh -c 'test "$HOME" != "" && test -z "${SSH_AUTH_SOCK:-}"' \
    || { echo "bwrap containment check failed" >&2; exit 1; }
fi

echo "smoke ok: $status_line"
