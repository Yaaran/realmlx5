#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# From a checkout to an installer package, in one command: configure, build,
# run the offline tests, make the enabled candidate and package it.
# Installs nothing and loads nothing.
#
# usage: bash tools/release.sh [NAME=VALUE ...]
# The arguments are the candidate's personality settings (tools/candidate.sh).
set -euo pipefail
cd "$(dirname "$0")/.."
generator=()
if [ ! -f build/CMakeCache.txt ] && command -v ninja >/dev/null 2>&1; then generator=(-G Ninja); fi
cmake -S . -B build ${generator[@]+"${generator[@]}"}
cmake --build build
cmake --build build --target check
/bin/bash tools/candidate.sh build "$@"
/bin/bash tools/install-native.sh --check
/bin/bash tools/make-pkg.sh
/bin/cat local/install/manifest.json
