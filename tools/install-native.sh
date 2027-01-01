#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Install only the native kext, userspace provider and provider configuration.
# No Recovery settings, restarts, firmware changes or driver unloads are automated.
set -euo pipefail
case "${1:-}" in
  --help|-h) printf '%s\n' 'Usage: bash tools/install-native.sh --check | --install'; exit 0 ;;
  --check|--install) [ "$#" = 1 ] ;;
  *) printf '%s\n' 'Use --check for preflight or --install for an authenticated install.' >&2; exit 2 ;;
esac
mode=$1
repo_dir="$(cd "$(dirname "$0")/.." && pwd)"
cd "$repo_dir"
# Any macOS 27 build (numbered 26 and a letter). The audited list is kept in
# step with driver/abi/apple_build_ids.h; on another macOS 27 build the driver
# runs the same way, unaudited, and this says so.
case "$(/usr/bin/sw_vers -buildVersion)" in 26A428|26B5101f|26A434|26B131|26C91|26C62) ;;
  26[A-Z][0-9]*) printf '%s\n' "Warning: macOS build $(/usr/bin/sw_vers -buildVersion) has not been audited for the driver. It reads Apple's RDMA structures at fixed offsets; if this build moved one, expect a kernel panic rather than a clean failure." >&2 ;;
  *) printf '%s\n' 'realmlx5 runs on macOS 27 only.' >&2; exit 1 ;;
esac
[ -d local/install/RealMLX5CX5Native.kext ]
[ -f build/librealmlx5-rdmav34.so ]
/usr/bin/codesign --verify --strict local/install/RealMLX5CX5Native.kext
[ "$(/usr/libexec/PlistBuddy -c 'Print CFBundleIdentifier' local/install/RealMLX5CX5Native.kext/Contents/Info.plist)" = org.pancakes.realmlx5 ]
[ "$(/usr/libexec/PlistBuddy -c 'Print CFBundleVersion' local/install/RealMLX5CX5Native.kext/Contents/Info.plist)" = 1.0fc2 ]
for key in RealMLX5LabEnabled RealMLX5UserQueues RealMLX5UserBlueFlame; do
  [ "$(/usr/libexec/PlistBuddy -c "Print IOKitPersonalities:RealMLX5CX5Native:$key" local/install/RealMLX5CX5Native.kext/Contents/Info.plist)" = true ]
done
# The UUID is printed for the record; dwarfdump comes with the developer
# tools, which a Mac that only installs the driver need not have.
/usr/bin/dwarfdump --uuid local/install/RealMLX5CX5Native.kext/Contents/MacOS/RealMLX5CX5Native 2>/dev/null ||
  /usr/bin/shasum -a 256 local/install/RealMLX5CX5Native.kext/Contents/MacOS/RealMLX5CX5Native
/usr/bin/shasum -a 256 build/librealmlx5-rdmav34.so
[ -f build/realmlx5.8 ] && [ -f tools/_realmlx5 ] || { printf '%s\n' 'Missing build/realmlx5.8 or tools/_realmlx5 (the manual page and completion); build first: cmake --build build' >&2; exit 1; }
[ -f build/realmlx5 ] || { printf '%s\n' 'Missing build/realmlx5 (the command-line tool); build first: cmake --build build' >&2; exit 1; }
if [ -e /Library/Extensions/MCDMACX5Native.kext ]; then
  printf '%s\n' 'An MCDMA driver is installed; --install will back it up and replace it.'
fi
if [ "$mode" = --check ]; then
  printf '%s\n' 'Preflight passed; nothing installed and no security settings changed.'
  exit 0
fi
[ "$(/usr/bin/id -u)" = 0 ] || { printf '%s\n' 'Run --install with sudo.' >&2; exit 2; }
backup=$(/usr/bin/mktemp -d '/Library/Application Support/realmlx5-backup.XXXXXX')
for item in /Library/Extensions/RealMLX5CX5Native.kext /usr/local/lib/rdma/librealmlx5-rdmav34.so /etc/libibverbs.d/realmlx5.driver; do
  if [ -e "$item" ]; then /usr/bin/ditto "$item" "$backup/$(/usr/bin/basename "$item")"; fi
done
# This driver started from MCDMA and claims the same PCI functions. An MCDMA
# installation is preserved in the backup, then removed, so two drivers and
# two verbs providers are never installed for one card.
for item in /Library/Extensions/MCDMACX5Native.kext /usr/local/lib/rdma/libmcdma-rdmav34.so /etc/libibverbs.d/mcdma.driver; do
  if [ -e "$item" ]; then
    /usr/bin/ditto "$item" "$backup/$(/usr/bin/basename "$item")"
    /bin/rm -rf "$item"
    printf 'Replaced MCDMA item: %s\n' "$item"
  fi
done
printf 'Backup: %s\n' "$backup"
/usr/bin/ditto local/install/RealMLX5CX5Native.kext /Library/Extensions/RealMLX5CX5Native.kext
/usr/sbin/chown -R root:wheel /Library/Extensions/RealMLX5CX5Native.kext
/bin/chmod -R go-w /Library/Extensions/RealMLX5CX5Native.kext
/usr/bin/install -d -o root -g wheel -m 755 /usr/local/lib/rdma /etc/libibverbs.d
/usr/bin/install -o root -g wheel -m 755 build/librealmlx5-rdmav34.so /usr/local/lib/rdma/librealmlx5-rdmav34.so
printf 'driver /usr/local/lib/rdma/librealmlx5\n' > /etc/libibverbs.d/realmlx5.driver
/usr/sbin/chown root:wheel /etc/libibverbs.d/realmlx5.driver
# The command-line tool, where a shell finds it: /usr/local/bin is on the
# system's default path. An earlier installation's copy in the tool folder
# would be an older tool beside this one.
/usr/bin/install -d -o root -g wheel -m 755 /usr/local/bin
/usr/bin/install -o root -g wheel -m 755 build/realmlx5 /usr/local/bin/realmlx5
/bin/rm -f /usr/local/libexec/realmlx5/realmlx5
# Its manual page and zsh completion, where man and zsh look by default.
/usr/bin/install -d -o root -g wheel -m 755 /usr/local/share/man/man8 /usr/local/share/zsh/site-functions
/usr/bin/install -o root -g wheel -m 644 build/realmlx5.8 /usr/local/share/man/man8/realmlx5.8
/usr/bin/install -o root -g wheel -m 644 tools/_realmlx5 /usr/local/share/zsh/site-functions/_realmlx5
/bin/chmod 644 /etc/libibverbs.d/realmlx5.driver
/usr/bin/codesign --verify --strict /Library/Extensions/RealMLX5CX5Native.kext
/usr/bin/kmutil load --load-style start-and-match --bundle-path /Library/Extensions/RealMLX5CX5Native.kext
