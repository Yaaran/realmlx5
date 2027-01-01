#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Static checks for the project's own code. Changes nothing.
#
#   - every tracked shell script, with shellcheck
#   - every tracked Python file, with pyflakes
#   - every C and C++ file the build compiles, with clang-tidy (.clang-tidy),
#     except the files imported from rdma-core. Kernel sources are checked
#     as the offline tests compile them.
#
# usage: bash tools/lint.sh [BUILD_DIR]     (default build; it must be configured)
# Findings listed in tools/lint-known.txt are reported as known and do not
# fail the run: they are waiting for a change to the driver itself, or were
# judged not to be defects (the file says which). Anything else fails.
# Needs: brew install shellcheck llvm; python3 -m pip install pyflakes.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 2
build=${1:-build}
tidy=$(command -v clang-tidy || true)
[ -n "$tidy" ] || tidy=$(/bin/ls /opt/homebrew/opt/llvm/bin/clang-tidy /usr/local/opt/llvm/bin/clang-tidy 2>/dev/null | /usr/bin/head -1)
missing=
command -v shellcheck >/dev/null || missing="$missing shellcheck"
python3 -m pyflakes --version >/dev/null 2>&1 || missing="$missing pyflakes"
[ -n "$tidy" ] || missing="$missing clang-tidy"
[ -f "$build/compile_commands.json" ] || missing="$missing $build/compile_commands.json(configure-the-build)"
[ -z "$missing" ] || { printf 'lint: missing:%s\n' "$missing" >&2; exit 2; }
failed=0

# SC2016: the package builder writes text that must keep its dollar signs.
git ls-files -z -- '*.sh' | xargs -0 shellcheck -e SC2016 || failed=1
git ls-files -z -- '*.py' | xargs -0 python3 -m pyflakes || failed=1

work=$(/usr/bin/mktemp -d "${TMPDIR:-/tmp}/realmlx5-lint.XXXXXX")
trap '/bin/rm -rf "$work"' EXIT
sdk=$(/usr/bin/xcrun --sdk macosx --show-sdk-path)
python3 - "$build" "$PWD" > "$work/files" <<'PY'
import json, sys
build, root = sys.argv[1], sys.argv[2] + '/'
skip = ('lib/dr/src/dr/', 'lib/dr/src/include/')
files = sorted({e['file'] for e in json.load(open(build + '/compile_commands.json'))
                if e['file'].startswith(root) and '/' + build.strip('/') + '/' not in e['file']
                and not e['file'][len(root):].startswith(skip)})
sys.stdout.write('\0'.join(files))
PY
xargs -0 -P "$(/usr/sbin/sysctl -n hw.ncpu)" -n 1 "$tidy" -p "$build" --quiet "--extra-arg=-isysroot$sdk" < "$work/files" > "$work/out" 2>/dev/null
# A finding is its file, message and check: line numbers move with every edit.
/usr/bin/grep -E ': (warning|error): ' "$work/out" | /usr/bin/sed -e "s|^$PWD/||" -e 's/^\([^:]*\):[0-9]*:[0-9]*: /\1: /' | /usr/bin/sort -u > "$work/found"
/usr/bin/grep -v -e '^#' -e '^$' tools/lint-known.txt | /usr/bin/sort -u > "$work/known"
/usr/bin/comm -23 "$work/found" "$work/known" > "$work/new"
/usr/bin/comm -13 "$work/found" "$work/known" > "$work/gone"
if [ -s "$work/new" ]; then
  printf 'clang-tidy: new findings:\n'; /bin/cat "$work/new"
  failed=1
fi
if [ -s "$work/gone" ]; then
  printf 'clang-tidy: no longer found; remove from tools/lint-known.txt:\n'; /bin/cat "$work/gone"
  failed=1
fi
printf 'lint: %s known clang-tidy findings, %s new\n' "$(/usr/bin/wc -l < "$work/known" | /usr/bin/tr -d ' ')" "$(/usr/bin/wc -l < "$work/new" | /usr/bin/tr -d ' ')"
exit $failed
