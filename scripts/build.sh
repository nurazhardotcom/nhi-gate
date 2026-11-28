#!/usr/bin/env bash
# Dump a standalone executable at ./nhi-gate (gitignored).
set -euo pipefail
cd "$(dirname "$0")/.."
sbcl --no-userinit --no-sysinit --non-interactive \
  --eval '(require :asdf)' \
  --eval '(push (truename "./") asdf:*central-registry*)' \
  --eval '(asdf:load-system "nhi-gate")' \
  --eval '(sb-ext:save-lisp-and-die "nhi-gate" :toplevel (function nhi-gate.monitor:main) :executable t :save-runtime-options t)'
echo "built $(pwd)/nhi-gate"
