#!/usr/bin/env bash
# Run nhi-gate from source with a clean SBCL (no user init, no Quicklisp).
set -euo pipefail
cd "$(dirname "$0")/.."
exec sbcl --no-userinit --no-sysinit --non-interactive \
  --eval '(require :asdf)' \
  --eval '(push (truename "./") asdf:*central-registry*)' \
  --eval '(asdf:load-system "nhi-gate")' \
  --eval '(nhi-gate.monitor:main)' \
  --end-toplevel-options "$@"
