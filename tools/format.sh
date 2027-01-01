#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Format the project's own C and C++ with .clang-format, or with --check
# report the files that are not formatted and change nothing.
# The clang-format used is Xcode's, so everyone gets the same result.
set -euo pipefail
cd "$(dirname "$0")/.."
mode=${1:-}
files=()
while IFS= read -r -d '' file; do
  case "$file" in lib/dr/src/dr/*|lib/dr/src/include/*) continue ;; esac
  files+=("$file")
done < <(git ls-files -z -- '*.c' '*.h' '*.cpp' '*.hpp')
if [ "$mode" = --check ]; then
  unformatted=$( { /usr/bin/xcrun clang-format --dry-run --Werror "${files[@]}" 2>&1 || true; } |
                 /usr/bin/sed -n 's/^\([^ :][^:]*\):[0-9]*:[0-9]*: .*clang-format-violations.*/\1/p' | /usr/bin/sort -u)
  if [ -n "$unformatted" ]; then
    printf '%s\n' "$unformatted"
    printf 'Not formatted; run bash tools/format.sh\n' >&2; exit 1
  fi
  printf '%s files formatted\n' "${#files[@]}"
else
  /usr/bin/xcrun clang-format -i "${files[@]}"
  printf '%s files formatted\n' "${#files[@]}"
fi
