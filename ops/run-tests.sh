#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
QL_SETUP="${QUICKLISP_SETUP:-$HOME/quicklisp/setup.lisp}"

exec sbcl --noinform --non-interactive --disable-debugger \
  --load "$QL_SETUP" \
  --eval "(pushnew #P\"${ROOT_DIR}/\" asdf:*central-registry* :test #'equal)" \
  --eval "(asdf:test-system :nhi-gate)"
