#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Make the enabled, ad-hoc signed copy of the kernel extension that the
# install script and the package builder take: local/install/RealMLX5CX5Native.kext.
# The build's own bundle is left disabled and untouched. Installs nothing.
#
# usage: bash tools/candidate.sh BUILD_DIR [NAME=VALUE ...]
# Each NAME=VALUE sets a key of the bundle's personality. With none given,
# the three settings of docs/install.md are applied.
# `cmake --build build --target candidate` runs this with the settings in
# REALMLX5_CANDIDATE_SETTINGS.
set -euo pipefail
[ "$#" -ge 1 ] || { printf '%s\n' 'usage: bash tools/candidate.sh BUILD_DIR [NAME=VALUE ...]' >&2; exit 2; }
build=$(cd "$1" && pwd); shift
cd "$(dirname "$0")/.."
[ "$#" -gt 0 ] || set -- RealMLX5LabEnabled=true RealMLX5UserQueues=true RealMLX5UserBlueFlame=true
source_kext=$build/RealMLX5CX5Native.kext
[ -f "$source_kext/Contents/MacOS/RealMLX5CX5Native" ] || { printf 'No kernel extension in %s; build first.\n' "$build" >&2; exit 1; }
# Every kernel symbol the extension imports must be exported by a library it
# declares, or macOS refuses it before asking for approval. Checked against
# an installed kernel development kit; without one the check is skipped.
status=0
/usr/bin/python3 tools/kpicheck.py "$source_kext" || status=$?
[ "$status" -ne 1 ] || { printf 'The kernel extension imports symbols macOS does not export; not making a candidate.\n' >&2; exit 1; }
[ "$status" -eq 0 ] || printf 'The import check could not be made (no kernel development kit?); continuing.\n' >&2
[ -f "$build/librealmlx5-rdmav34.so" ] || { printf 'No provider in %s; build first.\n' "$build" >&2; exit 1; }
kext=local/install/RealMLX5CX5Native.kext
/bin/mkdir -p local/install
# A candidate already there is kept, under the identity of its binary.
if [ -e "$kext" ]; then
  old=$(/usr/bin/dwarfdump --uuid "$kext/Contents/MacOS/RealMLX5CX5Native" 2>/dev/null | /usr/bin/awk '{print $2}')
  kept=local/install/previous/${old:-unknown}-$(/bin/date +%Y%m%d-%H%M%S)
  /bin/mkdir -p "$kept"
  /bin/mv "$kext" "$kept/"
  [ ! -f local/install/manifest.json ] || /bin/mv local/install/manifest.json "$kept/"
  printf 'Previous candidate kept in %s\n' "$kept"
fi
/usr/bin/ditto --norsrc --noextattr --noqtn "$source_kext" "$kext"
plist=$kext/Contents/Info.plist
settings=
for setting in "$@"; do
  name=${setting%%=*}; value=${setting#*=}
  case "$name" in RealMLX5[A-Za-z0-9]*) ;; *) printf 'Not a personality setting: %s\n' "$setting" >&2; exit 2 ;; esac
  /usr/libexec/PlistBuddy -c "Print :IOKitPersonalities:RealMLX5CX5Native:$name" "$plist" >/dev/null 2>&1 ||
    { printf 'The personality has no key %s\n' "$name" >&2; exit 2; }
  /usr/libexec/PlistBuddy -c "Set :IOKitPersonalities:RealMLX5CX5Native:$name $value" "$plist"
  # The SR-IOV build's second personality has the same settings.
  if /usr/libexec/PlistBuddy -c "Print :IOKitPersonalities:RealMLX5CX5NativeVF:$name" "$plist" >/dev/null 2>&1; then
    /usr/libexec/PlistBuddy -c "Set :IOKitPersonalities:RealMLX5CX5NativeVF:$name $value" "$plist"
  fi
  settings="$settings${settings:+, }\"$name\": \"$value\""
done
# Ad-hoc unless REALMLX5_SIGN_IDENTITY names a Developer ID Application
# certificate in the keychain (one Apple has allowed to sign kernel
# extensions): then it is signed with that, the hardened runtime and a
# timestamp, which is what notarization takes.
if [ -n "${REALMLX5_SIGN_IDENTITY:-}" ]; then
  /usr/bin/codesign --force --deep --timestamp --options runtime --sign "$REALMLX5_SIGN_IDENTITY" "$kext"
else
  /usr/bin/codesign --force --deep --sign - "$kext" 2>/dev/null
fi
/usr/bin/codesign --verify --strict "$kext"
uuid=$(/usr/bin/dwarfdump --uuid "$kext/Contents/MacOS/RealMLX5CX5Native" | /usr/bin/awk '{print $2}')
provider=$(/usr/bin/shasum -a 256 "$build/librealmlx5-rdmav34.so" | /usr/bin/awk '{print $1}')
revision=$(/usr/libexec/PlistBuddy -c 'Print :RealMLX5SourceRevision' "$plist" 2>/dev/null || echo unknown)
bundle_version=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleVersion' "$plist")
version=$(/usr/libexec/PlistBuddy -c 'Print :RealMLX5Version' "$plist" 2>/dev/null || printf '%s' "$bundle_version")
/bin/cat > local/install/manifest.json <<JSON
{
  "version": "$version",
  "bundle_version": "$bundle_version",
  "source_revision": "$revision",
  "kernel_uuid": "$uuid",
  "provider_sha256": "$provider",
  "settings": { $settings },
  "sdk": "$(/usr/bin/xcrun --sdk macosx --show-sdk-version)",
  "built_on_macos": "$(/usr/bin/sw_vers -buildVersion)",
  "made": "$(/bin/date -u +%Y-%m-%dT%H:%M:%SZ)"
}
JSON
printf 'Candidate: %s\n  version %s, source %s\n  kernel UUID %s\n  provider SHA-256 %s\n  manifest local/install/manifest.json\nNot installed.\n' \
  "$kext" "$version" "$revision" "$uuid" "$provider"
