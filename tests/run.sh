#!/usr/bin/env bash
# Builds and runs the unit tests. Exit code 0 = all passed.
#
#   tests/run.sh              everything
#   tests/run.sh yaml acl     only tests whose name contains "yaml" or "acl"
#   tests/run.sh --list       list test names
set -euo pipefail
cd "$(dirname "$0")/.."

webview/embed.sh
make -s -C tests -j"$(nproc)"

build/chalkline-tests "$@"
