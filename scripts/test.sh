#!/usr/bin/env bash
# Run the Lisp suite and the live loopback smoke test.
set -euo pipefail
cd "$(dirname "$0")/.."
sbcl --no-userinit --no-sysinit --non-interactive \
  --eval '(require :asdf)' \
  --eval '(push (truename "./") asdf:*central-registry*)' \
  --eval '(asdf:test-system "nhi-gate")'
bash scripts/smoke.sh
