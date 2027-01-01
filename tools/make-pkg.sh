#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Build a macOS installer package from the prepared candidate. Nothing is
# installed, loaded or changed on this Mac: the result is a file.
#
# Input is what tools/install-native.sh installs: the enabled, ad-hoc-signed
# local/install/RealMLX5CX5Native.kext and the provider and tools in build/.
# The package installs the kernel extension, the verbs provider, the provider
# configuration and the validation tools, backs up what it replaces, and asks
# macOS to load the driver. Recovery settings, approval in System Settings and
# the restart remain the owner's actions. The package is not signed, unless
# these are set (docs/install.md, "A signed package"):
#   REALMLX5_SIGN_IDENTITY       Developer ID Application: signs the tool and
#                                the provider (tools/candidate.sh signs the
#                                kernel extension with the same)
#   REALMLX5_INSTALLER_IDENTITY  Developer ID Installer: signs the package
#   REALMLX5_NOTARY_PROFILE      a notarytool keychain profile: the package is
#                                sent to Apple's notary service and stapled
set -euo pipefail
case "${1:-}" in --help|-h) printf '%s\n' 'Usage: bash tools/make-pkg.sh [OUTPUT.pkg]'; exit 0 ;; esac
[ "$#" -le 1 ] || { printf '%s\n' 'Usage: bash tools/make-pkg.sh [OUTPUT.pkg]' >&2; exit 2; }
repo_dir="$(cd "$(dirname "$0")/.." && pwd)"
cd "$repo_dir"
export COPYFILE_DISABLE=1
kext=local/install/RealMLX5CX5Native.kext
# The same preflight as the script installer: candidate present, signed,
# enabled, and this macOS build audited.
/bin/bash tools/install-native.sh --check
version=$(/usr/libexec/PlistBuddy -c 'Print CFBundleVersion' "$kext/Contents/Info.plist")
# The version people see (1.0rc2); the bundle's own is in the form macOS requires (1.0fc2).
shown=$(/usr/libexec/PlistBuddy -c 'Print RealMLX5Version' "$kext/Contents/Info.plist" 2>/dev/null || printf '%s' "$version")
uuid=$(/usr/bin/dwarfdump --uuid "$kext/Contents/MacOS/RealMLX5CX5Native" | /usr/bin/awk '{print $2}')
kext_sha=$(/usr/bin/shasum -a 256 "$kext/Contents/MacOS/RealMLX5CX5Native" | /usr/bin/awk '{print $1}')
out=${1:-build/realmlx5-$shown.pkg}
# One list of audited builds: the installer script's.
builds=$(/usr/bin/sed -n 's/^case "\$(\/usr\/bin\/sw_vers -buildVersion)" in \([^)]*\)) ;;$/\1/p' tools/install-native.sh)
[ -n "$builds" ] || { printf '%s\n' 'Could not read the audited build list from tools/install-native.sh' >&2; exit 1; }
stage=$(/usr/bin/mktemp -d "${TMPDIR:-/tmp}/realmlx5-pkg.XXXXXX")
trap '/bin/rm -rf "$stage"' EXIT
root=$stage/root; scripts=$stage/scripts; res=$stage/resources
/bin/mkdir -p "$root/Library/Extensions" "$root/usr/local/lib/rdma" "$root/etc/libibverbs.d" \
  "$root/usr/local/libexec/realmlx5" "$scripts" "$res"
/usr/bin/ditto --norsrc --noextattr --noqtn "$kext" "$root/Library/Extensions/RealMLX5CX5Native.kext"
/usr/bin/install -m 755 build/librealmlx5-rdmav34.so "$root/usr/local/lib/rdma/librealmlx5-rdmav34.so"
printf 'driver /usr/local/lib/rdma/librealmlx5\n' > "$root/etc/libibverbs.d/realmlx5.driver"
/bin/chmod 644 "$root/etc/libibverbs.d/realmlx5.driver"
# The one tool a user runs. The check and test programs are built too, and are
# used from build/ in a source checkout; they are not installed.
[ -f build/realmlx5 ] || { printf '%s\n' 'Missing build/realmlx5; build first: cmake --build build' >&2; exit 1; }
# It goes where a shell finds it: /usr/local/bin is on the system's default
# path (/etc/paths). Only the uninstaller is in the tool folder.
/bin/mkdir -p "$root/usr/local/bin"
/usr/bin/install -m 755 build/realmlx5 "$root/usr/local/bin/realmlx5"
# The linker records the build directory's paths in the tool for a debugger;
# the installed copy carries none. Stripping ends the linker's signature, so
# it is signed again (ad hoc here, with the identity below when one is given).
/usr/bin/strip -S "$root/usr/local/bin/realmlx5"
/usr/bin/codesign --force --sign - "$root/usr/local/bin/realmlx5"
# Its manual page (man realmlx5) and its zsh completion, where man and zsh
# look without being told: both are made from the tool's own command list.
[ -f build/realmlx5.8 ] || { printf '%s\n' 'Missing build/realmlx5.8; build first: cmake --build build' >&2; exit 1; }
/bin/mkdir -p "$root/usr/local/share/man/man8" "$root/usr/local/share/zsh/site-functions"
/usr/bin/install -m 644 build/realmlx5.8 "$root/usr/local/share/man/man8/realmlx5.8"
/usr/bin/install -m 644 tools/_realmlx5 "$root/usr/local/share/zsh/site-functions/_realmlx5"
# The userspace libraries a port of DPDK or TRex links, as a Linux package of
# rdma-core supplies libmlx5: the DevX library and the steering engine, their
# headers and pkg-config files, in the places the compiler already looks.
# Each keeps its own license; the texts are installed beside them.
for item in build/librealmlx5devx.a build/librealmlx5dr.a; do
  [ -f "$item" ] || { printf 'Missing %s; build first: cmake --build build\n' "$item" >&2; exit 1; }
done
doc=$root/usr/local/share/doc/realmlx5
/bin/mkdir -p "$root/usr/local/lib/pkgconfig" "$root/usr/local/include" "$doc/devx" "$doc/dr"
/usr/bin/install -m 644 build/librealmlx5devx.a build/librealmlx5dr.a "$root/usr/local/lib/"
/usr/bin/install -m 644 lib/devx/include/realmlx5_devx_shim.h lib/dr/include/realmlx5_dr.h driver/abi/realmlx5_devx.h "$root/usr/local/include/"
printf 'prefix=/usr/local\nName: realmlx5-devx\nDescription: DevX library for a realmlx5 port\nVersion: %s\nLibs: -L${prefix}/lib -lrealmlx5devx -framework IOKit -framework CoreFoundation\nCflags: -I${prefix}/include\n' "$version" \
  > "$root/usr/local/lib/pkgconfig/realmlx5-devx.pc"
printf 'prefix=/usr/local\nName: realmlx5-dr\nDescription: mlx5 software steering (mlx5dv_dr) for a realmlx5 port\nVersion: %s\nRequires: realmlx5-devx\nLibs: -L${prefix}/lib -lrealmlx5dr\nCflags: -I${prefix}/include\n' "$version" \
  > "$root/usr/local/lib/pkgconfig/realmlx5-dr.pc"
/usr/bin/install -m 644 LICENSE NOTICE PROVENANCE.md "$doc/"
/usr/bin/install -m 644 lib/devx/LICENSE lib/devx/NOTICE "$doc/devx/"
/usr/bin/install -m 644 lib/dr/PROVENANCE lib/dr/licenses/* "$doc/dr/"
# A text file's extended attributes would be packed as a second file beside it.
/usr/bin/xattr -cr "$doc" "$root/usr/local/share/man" "$root/usr/local/share/zsh"
/usr/bin/codesign --verify --strict "$root/Library/Extensions/RealMLX5CX5Native.kext"
if [ -n "${REALMLX5_SIGN_IDENTITY:-}" ]; then
  /usr/bin/codesign --force --timestamp --options runtime --sign "$REALMLX5_SIGN_IDENTITY" \
    "$root/usr/local/bin/realmlx5" "$root/usr/local/lib/rdma/librealmlx5-rdmav34.so"
fi
# The uninstaller is installed with the tools. It removes what the package
# wrote and nothing else; the backups stay.
cat > "$root/usr/local/libexec/realmlx5/uninstall.sh" <<'SCRIPT'
#!/bin/bash
# Remove realmlx5. Run with sudo in Terminal (macOS's approval prompt for the
# rebuild names root, and cannot be answered, when this runs from Installer),
# then restart: a loaded driver stays in the
# kernel until the restart, so stop RDMA jobs first.
set -euo pipefail
[ "$(/usr/bin/id -u)" = 0 ] || { echo 'Run with sudo.' >&2; exit 1; }
/bin/rm -rf /Library/Extensions/RealMLX5CX5Native.kext /usr/local/lib/rdma/librealmlx5-rdmav34.so \
            /etc/libibverbs.d/realmlx5.driver /usr/local/libexec/realmlx5 /usr/local/bin/realmlx5 \
            /usr/local/share/man/man8/realmlx5.8 /usr/local/share/zsh/site-functions/_realmlx5 \
            /usr/local/lib/librealmlx5devx.a /usr/local/lib/librealmlx5dr.a \
            /usr/local/lib/pkgconfig/realmlx5-devx.pc /usr/local/lib/pkgconfig/realmlx5-dr.pc \
            /usr/local/include/realmlx5_devx_shim.h /usr/local/include/realmlx5_dr.h /usr/local/include/realmlx5_devx.h \
            /usr/local/share/doc/realmlx5 '/Library/Application Support/realmlx5'
/usr/sbin/pkgutil --forget org.pancakes.realmlx5.pkg >/dev/null 2>&1 || true
/usr/sbin/pkgutil --forget org.pancakes.realmlx5.uninstall >/dev/null 2>&1 || true
# The names of the builds before 2026-12-31.
/usr/sbin/pkgutil --forget org.realmlx5.cx5.pkg >/dev/null 2>&1 || true
/usr/sbin/pkgutil --forget org.realmlx5.cx5.uninstall >/dev/null 2>&1 || true
# macOS keeps its own copy of the extension in the auxiliary kext collection
# and goes on loading it from there after the bundle is gone. kmutil(8),
# "To uninstall a kext from the Auxiliary kext collection": delete the
# bundle, run `kmutil rebuild`, authorize the rebuild, restart.
echo 'realmlx5 files removed. Asking macOS to drop the driver from its extension collection: confirm and authorize when asked.'
/usr/bin/kmutil rebuild || echo 'The rebuild did not finish. Run "sudo kmutil rebuild" in Terminal; until it succeeds the driver still loads at every restart.' >&2
echo 'Restart to unload the driver. Backups remain in /Library/Application Support/realmlx5-backup.* (MCDMA-backup.* from older versions)'
SCRIPT
/bin/chmod 755 "$root/usr/local/libexec/realmlx5/uninstall.sh"
/bin/bash -n "$root/usr/local/libexec/realmlx5/uninstall.sh"

cat > "$scripts/preinstall" <<SCRIPT
#!/bin/bash
# Runs as root before the files are written. \$3 is the target volume.
set -euo pipefail
[ "\${3:-/}" = / ] || { echo 'realmlx5: install on the startup volume only' >&2; exit 1; }
case "\$(/usr/bin/sw_vers -buildVersion)" in $builds) ;;
  26[A-Z][0-9]*) echo 'realmlx5: warning: this macOS 27 build has not been audited for the driver; installing anyway' >&2 ;;
  *) echo 'realmlx5: macOS 27 only' >&2; exit 1 ;;
esac
backup=\$(/usr/bin/mktemp -d '/Library/Application Support/realmlx5-backup.XXXXXX')
for item in /Library/Extensions/RealMLX5CX5Native.kext /usr/local/lib/rdma/librealmlx5-rdmav34.so /etc/libibverbs.d/realmlx5.driver \\
            /Library/Extensions/MCDMACX5Native.kext /usr/local/lib/rdma/libmcdma-rdmav34.so /etc/libibverbs.d/mcdma.driver; do
  if [ -e "\$item" ]; then /usr/bin/ditto "\$item" "\$backup/\$(/usr/bin/basename "\$item")"; fi
done
# realmlx5 started from MCDMA and claims the same PCI functions, so an MCDMA
# installation is removed after it is backed up. The previous realmlx5 bundle
# is removed too, so the new one is not merged into it, and so is the tool
# folder: an earlier package put programs there that this one does not carry,
# and an upgrade would leave them behind beside the new tool.
/bin/rm -rf /Library/Extensions/MCDMACX5Native.kext /usr/local/lib/rdma/libmcdma-rdmav34.so /etc/libibverbs.d/mcdma.driver \\
            /Library/Extensions/RealMLX5CX5Native.kext /usr/local/libexec/realmlx5 /usr/local/bin/realmlx5
echo "realmlx5: backup of the previous installation: \$backup"
printf '%s\n' "\$backup" > '/Library/Application Support/realmlx5-last-backup.txt'
SCRIPT
cat > "$scripts/postinstall" <<SCRIPT
#!/bin/bash
# Runs as root after the files are written.
set -euo pipefail
k=/Library/Extensions/RealMLX5CX5Native.kext
/usr/sbin/chown -R root:wheel "\$k"
/bin/chmod -R go-w "\$k"
/usr/sbin/chown root:wheel /usr/local/lib/rdma/librealmlx5-rdmav34.so /etc/libibverbs.d/realmlx5.driver
/usr/bin/codesign --verify --strict "\$k"
# The installed binary is the one this package was built from. Compared by
# digest, with a program every Mac has: dwarfdump comes only with the
# developer tools, and without them this step failed after a good install.
[ "\$(/usr/bin/shasum -a 256 "\$k/Contents/MacOS/RealMLX5CX5Native" | /usr/bin/awk '{print \$1}')" = $kext_sha ]
# The first load of a new build is refused until the owner approves it in
# System Settings > Privacy & Security and restarts; that is not a failure.
/usr/bin/kmutil load --load-style start-and-match --bundle-path "\$k" || \\
  echo 'realmlx5: installed. Approve the extension in System Settings > Privacy & Security, then restart.'
SCRIPT
/bin/chmod 755 "$scripts/preinstall" "$scripts/postinstall"
/bin/bash -n "$scripts/preinstall"; /bin/bash -n "$scripts/postinstall"
# Install to this path only, whatever version is there: never let the installer
# relocate to, or skip because of, another copy of the kernel extension.
/usr/bin/pkgbuild --analyze --root "$root" "$stage/components.plist" >/dev/null
[ "$(/usr/bin/plutil -extract 0.RootRelativeBundlePath raw "$stage/components.plist")" = Library/Extensions/RealMLX5CX5Native.kext ]
/usr/libexec/PlistBuddy -c 'Set :0:BundleIsVersionChecked false' "$stage/components.plist"
/usr/libexec/PlistBuddy -c 'Add :0:BundleIsRelocatable bool false' "$stage/components.plist"
/bin/mkdir -p "$(dirname "$out")"
/usr/bin/pkgbuild --root "$root" --scripts "$scripts" --component-plist "$stage/components.plist" \
  --identifier org.pancakes.realmlx5.pkg --version "$version" --install-location / --ownership recommended \
  "$stage/realmlx5-component.pkg" >/dev/null
# The product archive is what opens in Installer: it adds the screens and
# refuses another architecture or another major version of macOS before
# anything is written, and warns on a macOS 27 build that was not audited.
cat > "$res/welcome.txt" <<TEXT
realmlx5 $shown

This installs the realmlx5 driver for NVIDIA/Mellanox ConnectX cards in Ethernet mode: the kernel extension, its RDMA verbs provider, the realmlx5 tool, and the DevX and steering libraries that ports of DPDK and similar software link.

First-time pre-installation instructions:
  1. Enter Recovery:
       Shut down, then hold the power button until startup options appear, and choose Options.
  2. Reduce security:
       Utilities > Startup Security Utility, then choose Reduced Security and tick "Allow user management of kernel extensions from identified developers".
  3. Enable RDMA and disable SIP:
       Utilities > Terminal, then run:
         rdma_ctl enable
         csrutil disable
  4. Restart into macOS.

Before upgrading an existing installation:
  - Stop any RDMA or network jobs that use the ConnectX ports.

After installation:
  1. Approve the extension in System Settings > Privacy & Security when macOS asks.
  2. Restart.

An existing realmlx5 or MCDMA installation is backed up to /Library/Application Support/realmlx5-backup.* and replaced.
TEXT
cat > "$res/conclusion.txt" <<TEXT
realmlx5 $shown is installed.

Next:
  1. If macOS asks, approve the extension in System Settings > Privacy & Security.
  2. Restart. The new driver runs only after the restart.
  3. Each port appears in System Settings > Network as an Ethernet service.

Tool: realmlx5 in Terminal (/usr/local/bin/realmlx5)
Remove: sudo /usr/local/libexec/realmlx5/uninstall.sh in Terminal, approve the change macOS asks about, restart
The previous installation's backup is named in /Library/Application Support/realmlx5-last-backup.txt
TEXT
/bin/cp LICENSE "$res/license.txt"
js_builds=$(printf '%s' "$builds" | /usr/bin/sed "s/|/','/g")
cat > "$stage/distribution.xml" <<XML
<?xml version="1.0" encoding="utf-8"?>
<installer-gui-script minSpecVersion="2">
  <title>realmlx5 $shown</title>
  <welcome file="welcome.txt"/>
  <license file="license.txt"/>
  <conclusion file="conclusion.txt"/>
  <options customize="never" require-scripts="false" hostArchitectures="arm64" rootVolumeOnly="true"/>
  <domains enable_anywhere="false" enable_currentUserHome="false" enable_localSystem="true"/>
  <installation-check script="check()"/>
  <script>
function check() {
  var builds = ['$js_builds'];
  var build = system.version.ProductBuildVersion;
  for (var i = 0; i &lt; builds.length; i++) if (builds[i] == build) return true;
  if (/^26[A-Z][0-9]/.test(build)) {
    my.result.type = 'Warn';
    my.result.title = 'This macOS 27 build has not been audited for realmlx5';
    my.result.message = 'This Mac runs build ' + build + '. Audited builds: ' + builds.join(', ') + '. The driver reads kernel structures at fixed places; if this build moved one, the Mac can panic. You can continue.';
    return false;
  }
  my.result.type = 'Fatal';
  my.result.title = 'realmlx5 needs macOS 27';
  my.result.message = 'This Mac runs build ' + build + '.';
  return false;
}
  </script>
  <choices-outline><line choice="default"/></choices-outline>
  <choice id="default" title="realmlx5"><pkg-ref id="org.pancakes.realmlx5.pkg"/></choice>
  <pkg-ref id="org.pancakes.realmlx5.pkg" version="$version">realmlx5-component.pkg</pkg-ref>
</installer-gui-script>
XML
/usr/bin/xmllint --noout "$stage/distribution.xml"
if [ -n "${REALMLX5_INSTALLER_IDENTITY:-}" ]; then
  /usr/bin/productbuild --distribution "$stage/distribution.xml" --resources "$res" --package-path "$stage" \
    --sign "$REALMLX5_INSTALLER_IDENTITY" --timestamp "$out" >/dev/null
else
  /usr/bin/productbuild --distribution "$stage/distribution.xml" --resources "$res" --package-path "$stage" "$out" >/dev/null
fi
if [ -n "${REALMLX5_NOTARY_PROFILE:-}" ]; then
  /usr/bin/xcrun notarytool submit "$out" --keychain-profile "$REALMLX5_NOTARY_PROFILE" --wait
  /usr/bin/xcrun stapler staple "$out"
fi
printf 'Package: %s\n' "$out"
printf 'Driver %s (bundle version %s), UUID %s\n' "$shown" "$version" "$uuid"
/usr/bin/shasum -a 256 "$out"
if [ -n "${REALMLX5_INSTALLER_IDENTITY:-}" ]; then
  printf '%s\n' 'Not installed. To install: open the package, or sudo /usr/sbin/installer -pkg PACKAGE -target /'
else
  printf '%s\n' 'Not installed. To install: open the package (unsigned: right-click, Open), or sudo /usr/sbin/installer -pkg PACKAGE -target /'
fi
