#!/bin/sh
# Local checks for install.sh: shellcheck if present, then the container tests (Docker and Python 3 needed).
set -u
here=$(cd "$(dirname "$0")" && pwd)
fail=0

if command -v shellcheck >/dev/null 2>&1; then
  if shellcheck -s sh "$here/install.sh" "$here/test.sh"; then echo "shellcheck: ok"; else fail=1; fi
else
  echo "shellcheck: not installed, skipped (apt install shellcheck / brew install shellcheck)"
fi

if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  py=$(command -v python3 || command -v python)
  "$py" "$here/tests/run.py" "$@" || fail=1
else
  echo "docker: daemon not reachable, container tests skipped"
  fail=1
fi

exit "$fail"
