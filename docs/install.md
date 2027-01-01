# Install the native driver

This is a development build for supervised hardware testing, not a signed consumer installer. These instructions target the 1.0rc2 driver. Neither the install script nor the package has been run on a Mac with no earlier installation in its current form; the script's route was last checked that way on upstream MCDMA, before the rename to realmlx5.

Read the removal section before starting. An experimental kernel driver can crash the Mac, and the development security settings reduce system protection. Have a backup, physical access and a separate management connection. Do not use the CX5 link for the SSH or Screen Sharing session that manages installation.

## Hardware and software used

| Component | Lab configuration |
|---|---|
| Mac | Mac Studio (Mac17,15), Apple M5 Ultra, 256 GB unified memory |
| macOS | macOS 27.3.1, build `26C91` |
| Enclosure | OWC Helios 5S, a Thunderbolt 5 PCIe enclosure |
| Mac NIC | Mellanox ConnectX-5 Ex EN, MCX516A-CDAT, dual QSFP28; PCI ID `15b3:1019`, firmware 16.28.2006. The driver also attaches to ConnectX-4, 4 Lx, 5, 6, 6 Dx, 6 Lx and 7 in Ethernet mode; none of those has been run |
| Mac cable | Thunderbolt 5 cable from the Studio to the powered enclosure |
| Switch | MikroTik CRS804-4DDQ. Both ports of the card and every peer are on it |
| Network link | 100GBASE-CR4 on each port of the card |
| Peers | Four NVIDIA DGX Sparks, each with its ConnectX-7 Ethernet interface, running Linux's mlx5 driver |
| Link settings | Ethernet MTU 9000, RC path MTU 4096 |
| Build tools | Xcode with the macOS 27 SDK, CMake, and Python 3 |

One Linux RoCE peer is enough for this guide, on a switch or cabled directly. QSFP28 is the cable connector, not SFP28. The card's port rate is not a claim of measured throughput: the Thunderbolt PCIe tunnel is the limit, and both ports share it. [architecture.md](architecture.md) has the figures measured on this setup.

The driver loads on any macOS 27 build. The audited builds, whose RDMA structures were compared with `tools/compare-apple-build.py`, are `26A428`, `26A434`, `26B5101f`, `26B131` and `26C91` (`driver/abi/apple_build_ids.h`; one note each in [builds/](builds)). On any other macOS 27 build the registry shows `RealMLX5BuildAudited = No` and the installer prints a warning. The RDMA code reads Apple's kernel structures at fixed offsets, so a build that moved one fails as a kernel panic, not a clean error; on an unaudited build be ready to restore the previous installation. Other major versions of macOS are refused. Check `sw_vers -buildVersion`.

Apple's built-in AppleEthernetMLX5 Ethernet driver and Apple's Thunderbolt RDMA enablement are separate from this native CX5 RDMA provider. realmlx5 requires exclusive ownership of the selected CX5 PCI functions; installing and loading the kext does not prove that it won the device match. Use Wi-Fi or another Ethernet interface for management.

## 1. Enable RDMA and developer kernel extensions in Recovery

Shut down the Mac, hold its power button until startup options appear, then choose Options → Continue and authenticate. These changes require physical access to Recovery.

Open Utilities → Startup Security Utility, select the startup disk, open Security Policy, choose **Reduced Security**, and tick **Allow user management of kernel extensions from identified developers**. Apply the change. Select Reduced Security; do not disable that option. The remote-management checkbox is not a substitute for user-managed kernel extensions.

In Utilities → Terminal, run:

```sh
rdma_ctl enable
```

That enables Apple's RDMA feature; it does not install realmlx5. For this project's current ad-hoc-signed development build, the tested lab setup also disabled SIP:

```sh
csrutil disable
```

SIP disablement is a separate development exception, not a general requirement for Apple's built-in RDMA or properly signed production kernel extensions. This can leave an Apple Silicon development system reporting Permissive policy. Do not disable authenticated-root protection, add unrelated boot arguments or disable other protections to imitate historical troubleshooting. Restart into normal macOS after applying the settings.

Apple documents [RDMA enablement in Recovery](https://developer.apple.com/documentation/technotes/tn3205-low-latency-communication-with-rdma-over-thunderbolt), [custom kernel extension installation](https://developer.apple.com/documentation/apple-silicon/installing-a-custom-kernel-extension) and [temporary SIP changes for development](https://developer.apple.com/documentation/security/disabling-and-enabling-system-integrity-protection).

In normal macOS, inspect the resulting state:

```sh
sw_vers -buildVersion
rdma_ctl status
csrutil status
csrutil authenticated-root status
```

## 2. Build and prepare a local copy

Run these commands from the repository root on the target Mac. The build needs Apple's SDK RDMA headers and `librdma`; Linux `libibverbs` is not a replacement for the Mac SDK library.

```sh
xcode-select -p
xcrun --sdk macosx --show-sdk-version
python3 tools/build.py test
python3 tools/build.py native
```

The build is CMake's (`CMakeLists.txt`; `brew install cmake`, and Ninja is used when it is installed). The two commands above configure `build/` once and run it; the same thing directly is `cmake -B build -G Ninja`, `cmake --build build` and `cmake --build build --target check`. The package and install scripts look for the products in `build/`. `bash tools/release.sh` runs every step of this section and the package builder in one command, and `cmake --build build --target candidate` runs the copy, settings, signing and identity commands below, keeping an earlier candidate under `local/install/previous/` and writing `local/install/manifest.json` (source revision, kernel UUID, provider SHA-256, settings).

SDK major version 27 is required. If `kmutil` later explicitly requires a Kernel Debug Kit, obtain the kit matching the running OS build from [Apple Developer Downloads](https://developer.apple.com/download/all/); do not substitute a nearby beta or bypass the missing-kit check. SDKs and KDKs are not included in this repository.

Every supported port becomes a [macOS network service](macos-ethernet.md) (`enN`) that also carries RDMA. On the lab Mac both ports come up after a restart with no startup job, and byte-verified RDMA passes on each in all three posting modes.

The build creates a disabled kernel extension. Make a separate enabled copy, then ad-hoc sign it:

```sh
mkdir -p local/install
# Stop if this destination already exists; preserve an earlier candidate.
test ! -e local/install/RealMLX5CX5Native.kext && \
  ditto build/RealMLX5CX5Native.kext local/install/RealMLX5CX5Native.kext
```

Run the following only after that copy succeeds:

```sh
/usr/libexec/PlistBuddy -c 'Set :IOKitPersonalities:RealMLX5CX5Native:RealMLX5LabEnabled true' local/install/RealMLX5CX5Native.kext/Contents/Info.plist
/usr/libexec/PlistBuddy -c 'Set :IOKitPersonalities:RealMLX5CX5Native:RealMLX5UserQueues true' local/install/RealMLX5CX5Native.kext/Contents/Info.plist
/usr/libexec/PlistBuddy -c 'Set :IOKitPersonalities:RealMLX5CX5Native:RealMLX5UserBlueFlame true' local/install/RealMLX5CX5Native.kext/Contents/Info.plist
codesign --force --deep --sign - local/install/RealMLX5CX5Native.kext
codesign --verify --strict local/install/RealMLX5CX5Native.kext
dwarfdump --uuid local/install/RealMLX5CX5Native.kext/Contents/MacOS/RealMLX5CX5Native
shasum -a 256 build/librealmlx5-rdmav34.so
```

Keep the enabled kext and provider from the same build together; if you rebuild, prepare and sign a new enabled copy before installing. Record the UUID and provider hash locally for the post-reboot checks. Rebuilding can change these values; do not compare a new build to an old published UUID as if they must match. These personality flags grant the tested features; userspace still opts into direct posting and BlueFlame separately.

## 3. Install, approve and restart

Finish any RDMA jobs and shut down the Mac before initially disconnecting the enclosure. Boot with the enclosure disconnected for installation. Existing experimental DriverKit versions of realmlx5 must be deactivated through their original app/uninstaller so they do not compete for the PCI function. Do not delete or modify Apple's built-in drivers.

The installer checks the build, saves any existing realmlx5 install and installs only the kernel extension, provider and provider configuration. It does not restart the Mac or alter security settings. Run it from the repository root:

```sh
bash tools/install-native.sh --check
sudo /bin/bash tools/install-native.sh --install
```

Keep the printed backup directory. If `kmutil` requests approval, open System Settings → Privacy & Security, approve `org.pancakes.realmlx5` or the displayed realmlx5 entry, authenticate and restart when macOS requests it. A load exit of zero alone does not establish that the new version owns the card. Do not repeatedly run the install block to dismiss an approval or dependency failure; read the actual error first.

After approval and restart, shut down, connect the powered enclosure over Thunderbolt 5 and the network cables, then boot and sign in. This avoids relying on unvalidated removal of a running driver with mapped DMA pages. A port can report link on both sides while cabled to the wrong peer port; confirm where each cable goes before configuring addresses.

On Mac laptops with Apple silicon, macOS can hold a newly connected accessory until the user approves it ([Apple: allow accessories to connect](https://support.apple.com/en-ie/102282)). Until **Allow accessory to connect** is accepted, System Information lists the enclosure on Thunderbolt but no PCI device behind it, so no driver can match the card. Confirm that `system_profiler SPPCIDataType` lists vendor `0x15b3` and the card's device ID before checking which driver owns it.

```sh
kmutil showloaded --list-only --variant-suffix release | grep org.pancakes.realmlx5
ioreg -r -c RealMLX5CX5Native -l
ifconfig -a
ibv_devices
```

Check version 1.0rc2 (`RealMLX5NativeVersion`; the bundle and `kmutil` show the same release as `1.0fc2`, the form macOS requires of a kernel extension) and the UUID recorded from your own signed build. A mismatched UUID means the expected build is not loaded. `RealMLX5Quarantined` or a nonzero startup error requires diagnosis, not repeated transfer attempts. Identify a CX5 by its native registry parent, PCI identity and Ethernet link layer. A system Ethernet interface can also have an `enN` name. Never select a Thunderbolt transport for a RoCE transfer.

### Installer package

`tools/make-pkg.sh` builds an installer package from the same prepared candidate, as an alternative to the script above:

```sh
bash tools/make-pkg.sh                 # writes build/realmlx5-1.0rc2.pkg; installs nothing
sudo /usr/sbin/installer -pkg build/realmlx5-1.0rc2.pkg -target /
```

It also opens in Installer: because it is unsigned, right-click it in Finder and choose Open. Installer shows what will happen, the license, and the approve-and-restart steps at the end, and refuses another architecture or a macOS version other than 27 before writing anything, and warns on a macOS 27 build that was not audited. The package also installs `/usr/local/libexec/realmlx5/uninstall.sh`, which removes what the package wrote and asks macOS to drop the extension from its auxiliary kext collection: run it with `sudo` in Terminal, approve the change macOS asks about, then restart. Without that rebuild the driver goes on loading at every restart; `sudo kmutil rebuild` does it by hand.

The package installs the kernel extension, the verbs provider, the provider configuration and the `realmlx5` tool (`/usr/local/bin/realmlx5`, on the default path, with its manual page, `man realmlx5`, and its zsh completion; the installation script puts them in the same places). `realmlx5 help` lists its commands, and `realmlx5 version` says whether the tool, the driver installed and the driver loaded are one build. The check and test programs are not installed; they are used from `build/` in a source checkout. macOS has no distribution to package the userspace libraries a port of DPDK or TRex links, as Linux has rdma-core, so the package carries those too: `librealmlx5devx.a` and `librealmlx5dr.a` in `/usr/local/lib`, their headers in `/usr/local/include`, `realmlx5-devx.pc` and `realmlx5-dr.pc` in `/usr/local/lib/pkgconfig`, and their license texts in `/usr/local/share/doc/realmlx5`. The compiler looks in those places already, so a build needs no path to a source checkout. The install script above does not install them. Installing the libraries from a package has not been run on any machine yet. Before writing anything it refuses a macOS version other than 27 and warns on a macOS 27 build that is not in the audited list, backs up an existing realmlx5 or MCDMA installation to `/Library/Application Support/realmlx5-backup.*`, and removes the MCDMA one. It then asks macOS to load the driver; approval in System Settings and the restart are the same as above. It changes no Recovery setting.

The package is unsigned and carries a kernel extension that is ad-hoc signed for a Mac in the development configuration of section 1, so it is not a general distribution. It has been used once, on 2026-12-22, to upgrade the lab Mac from an existing realmlx5 installation; the driver loaded after the restart and the RDMA, TCP and UDP checks passed. On 2026-12-27 it was installed on a Mac with no previous installation and removed again; `docs/hardware-validation.md` records that run and what it found.

### If Apple's driver owns the CX5

Apple's `AppleEthernetMLX5` matches the same card. When realmlx5's start fails, IOKit lets Apple's driver start instead, so a loaded realmlx5 extension that owns neither function usually means its start failed, not that matching went wrong. Two causes have been seen, both on upstream MCDMA ([issue #9](https://github.com/ashhart/MCDMA/issues/9)) and both fixed since: a card whose command-queue register read `0x80000156` before any command (the disabled-interface word, which the driver now accepts), and firmware that asked for more start-up pages than the driver's pool then held.

If the expected native interface (`enN`) is missing, stop before address configuration and collect the native parent properties from `ioreg -p IOService -l -w0` along with the driver child name for each CX5 function. In a diagnostic build, `RealMLX5NativeStartError` records a local failure even when the firmware command succeeded; `RealMLX5NativePagePhase` is 1 for boot pages or 2 for initial pages, and `RealMLX5NativePageStep` is 1 for `QUERY_PAGES`, 2 for count validation, 3 for allocation/mapping, or 4 for `MANAGE_PAGES`. `RealMLX5NativePageCountRaw` is the signed page count's 32-bit representation. A step of zero means the page path completed or was not entered. Review these properties together with `RealMLX5NativeLastOpcode`, `RealMLX5NativeTransportError`, `RealMLX5NativeFirmwareStatus`, `RealMLX5NativeFirmwareSyndrome`, and command-queue high/low; `LastOpcode=0x107` alone does not identify the local failure.

Do not clear a busy command queue, unload Apple's driver, change matching policy, or increase `IOProbeScore` as a troubleshooting shortcut. The native driver still refuses other programmed queue addresses. If native startup still fails, retain the diagnostics and follow the documented removal and recovery steps. Redact hardware addresses, serials and private paths before sharing diagnostics.

## 4. Configure the Linux peer and the Mac port

On the Spark, inspect `rdma link`, `ip -br link` and `ibv_devinfo`, select the ConnectX-7 port on the same network as the Mac's port, and record its netdev, RDMA device, port, MAC address and RoCE v2 GID index. Do not change the separate inter-Spark link. The Linux interface must be in Ethernet/RoCE mode with its normal `mlx5_core` and `mlx5_ib` drivers.

On a DGX Spark and other GB10-based peers, each QSFP port appears as two netdevs and two RDMA devices on separate PCIe functions, for example `enp1s0f1np1` / `rocep1s0f1` and `enP2p1s0f1np1` / `roceP2p1s0f1`, and both report link on the one cable. Pick one pair and use it consistently for `PEER_IF`, the RDMA device and the GID index.

Leave the peer port at its default autonegotiation and FEC settings. If the port reports `Link detected: no (Cable issue, Unsupported cable)`, read the cable's identification with `sudo ethtool -m "$PEER_IF"` before suspecting the card: a passive cable that does not name a 100GBASE-CR4 transceiver type may never link.

Clone this repository on the Spark too and check out the same commit as on the Mac before building the peer client. You can obtain that commit with `git rev-parse HEAD` in the Mac checkout.

For an Ubuntu-based peer with missing development tools, install `build-essential`, `libibverbs-dev`, `ibverbs-utils`, `rdma-core` and `iproute2` using its package manager. Build the supplied peer client:

```sh
mkdir -p build
cc -std=c11 -O2 -Wall -Wextra -Werror validation/verbs_peer.c -libverbs -o build/verbs-peer
```

Set `PEER_IF` to the selected physical port. **On an existing Ethernet network**, inspect the current interface, MTU and GID table first. Keep a shared link under its existing network manager. If the required MTU and MAC-derived RoCE v2 GID are already present, skip the interface changes below.

On a **dedicated, unaddressed link**, NetworkManager can keep retrying DHCP after the link comes up. Release that dedicated port before making manual changes so that a reconnect cannot replace them. This setting lasts only until the peer reboots ([NetworkManager: unmanaging devices](https://networkmanager.dev/docs/admins/#unmanaging-devices)):

```sh
sudo nmcli dev set "$PEER_IF" managed no
```

Then inspect its GIDs and addresses:

```sh
sudo ip link set dev "$PEER_IF" mtu 9000 up
ip -6 addr show dev "$PEER_IF" scope link
cat "/sys/class/net/$PEER_IF/address"
rdma link
ibv_devinfo
```

The current connector uses a MAC-derived IPv6 link-local GID. If the port uses a stable/privacy address instead, set `PEER_HWADDR` to its observed MAC and calculate the compatible address from the repository root on the peer:

```sh
PEER_GID=$(python3 -c 'import ipaddress,sys; m=bytes.fromhex(sys.argv[1].replace(":","")); print(ipaddress.IPv6Address(bytes([0xfe,0x80,0,0,0,0,0,0,m[0]^2,m[1],m[2],0xff,0xfe,m[3],m[4],m[5]])))' "$PEER_HWADDR")
sudo ip -6 addr add "$PEER_GID/64" dev "$PEER_IF"
```

Only add the address if it is absent. Choose its actual **RoCE v2** GID index from the RDMA device's `ports/1/gids` and `ports/1/gid_attrs/types` sysfs entries. Do not assume index 1 on every Linux installation.

On the Mac, find the wired port by its hardware MAC address in `networksetup -listallhardwareports` and give its service an address in **System Settings → Network**, leaving IPv6 enabled. See [macOS network services](macos-ethernet.md). No static neighbor or address command is needed on either host.

## 5. Verify RDMA before using it

```sh
build/cx5-native-check --provider /usr/local/lib/rdma/librealmlx5-rdmav34.so --require-gid
# installed from the package, with no checkout: realmlx5 check --require-gid
ibv_devinfo
```

Require a native CX5 port with `PORT_ACTIVE`, a nonzero RoCE v2 GID and a network-interface association. An unplugged second port can remain down. The checker requires at least one active CX5 port; inspect its printed device identity to confirm it is the one you wired.

Read [hardware validation](hardware-validation.md) and run the four-way byte-verifying check with `validation/runners/native_cross_host.py`. Its required arguments deliberately have no personal paths, SSH aliases or hardware addresses built in. Set the following variables in the shell where you run the test, using values from your own machines:

| Variable | Value to supply |
|---|---|
| `MAC_SSH` | SSH destination for the target Mac over its management connection |
| `PEER_SSH` | SSH destination for the Spark over its management connection |
| `MAC_CLIENT` | Absolute path to `build/native-verbs-peer` on the Mac |
| `MAC_CHECKER` | Absolute path to `build/cx5-native-check` on the Mac |
| `PEER_CLIENT` | Absolute path to `build/verbs-peer` on the Spark |
| `MAC_IF` | Wired native interface selected by MAC address and registry ownership |
| `PEER_IF` | Spark Ethernet interface physically connected to that CX5 port |
| `MAC_RDMA_DEVICE` | Corresponding CX5 device reported by Mac verbs discovery |
| `PEER_RDMA_DEVICE` | Corresponding CX7 device reported by Linux verbs discovery |
| `PEER_GID_INDEX` | Index of the selected MAC-derived link-local RoCE v2 GID on the Spark |

The runner uses a link-local address that macOS has on `MAC_IF`; `--mac-gid-index` selects another entry. Shell variables set on one machine are not automatically available in a terminal on the other. Keep any saved assignments in ignored `local/` files.

The example below assumes those variables are set and that both machines are reachable by noninteractive SSH over the management network:

```sh
mkdir -p results
python3 validation/runners/native_cross_host.py \
  --mac-host "$MAC_SSH" --peer-host "$PEER_SSH" \
  --mac-client "$MAC_CLIENT" --peer-client "$PEER_CLIENT" \
  --mac-provider /usr/local/lib/rdma/librealmlx5-rdmav34.so \
  --mac-checker "$MAC_CHECKER" \
  --mac-interface "$MAC_IF" --peer-interface "$PEER_IF" \
  --mac-device "$MAC_RDMA_DEVICE" --peer-device "$PEER_RDMA_DEVICE" \
  --peer-gid-index "$PEER_GID_INDEX" --path-mtu 4096 --ndp-state auto \
  --payload-bytes 4096 --mac-cq-map 0 --mac-user-post 0 --mac-user-bf 0 \
  --output results/functional-kernel.json
```

`MAC_CLIENT` is the absolute path to `build/native-verbs-peer` on the Mac, `MAC_CHECKER` to `build/cx5-native-check`, and `PEER_CLIENT` to `build/verbs-peer` on the Spark. Device names must come from live discovery, not from this guide's examples. Confirm noninteractive SSH access to both hosts on the management network.

Choose the neighbor policy per connection in `validation/runners/native_cross_host.py` or the Mac path of `validation/bandwidth/run_bw.py`:

- `--ndp-state permanent` (the runner's default) checks that both sides have preconfigured static neighbor entries.
- `--ndp-state auto` is for macOS network services. It uses ordinary IPv6 neighbor discovery on an active Ethernet port. It checks both cache entries for the selected endpoints, sends at most one scoped echo per unresolved side as needed, and reads both caches back before connecting the queue pairs. An existing correct static entry can coexist with a learned entry. An echo reply alone cannot pass the check.
- `--ndp-state learned` tests resolution without a preparatory echo. Both entries must be dynamic once both queue pairs reach RTS, before either endpoint can transfer payloads. Record the initial cache state separately when qualifying cold discovery.

In `auto` and `learned` modes, both runners check the selected interfaces, GIDs, hardware addresses and neighbor entries again once both endpoints report ready to send (RTS). This final check uses the remaining connection time and sends no probes. A failed check stops the transfer before the first payload. The bandwidth relay holds both `READY` messages until the check succeeds.

The `realmlx5` transfer test uses `auto` for Ethernet links. It checks that the Mac interface index still matches at RTS and records both pairs of neighbor states in `neighbors` and `neighborsAfterRts`.

For a mixed-state qualification, add `--ndp-state auto --require-neighbors learned permanent` to either runner. The Mac must learn the Linux address before connecting and still have a learned entry at RTS. The Linux reciprocal must already be permanent and remain so on every read. Omit `--require-neighbors` for normal automatic discovery.

All three modes check the selected GIDs and hardware addresses. None install, replace or delete neighbor entries or require sudo. These flags control the verification tools; application connections use their own peer selection and connection setup.

Require successful WRITE and READ in both initiation directions with verified bytes. Then repeat into separate result files using `--mac-cq-map 2 --mac-user-post 1 --mac-user-bf 0`, followed by `--mac-cq-map 2 --mac-user-post 1 --mac-user-bf 64`. These settings select the direct path and the BlueFlame-64 path respectively. Discovery, a green link or `rdma_ctl status` alone does not prove DMA transfer. Logs can include memory-region access keys and machine details; keep `results/` private.

## 6. Measure latency (optional)

Only after the three byte-verified modes pass. The same runner records both initiation directions at queue depth one:

```sh
python3 validation/runners/native_cross_host.py \
  --mac-host "$MAC_SSH" --peer-host "$PEER_SSH" \
  --mac-client "$MAC_CLIENT" --peer-client "$PEER_CLIENT" \
  --mac-provider /usr/local/lib/rdma/librealmlx5-rdmav34.so \
  --mac-checker "$MAC_CHECKER" \
  --mac-interface "$MAC_IF" --peer-interface "$PEER_IF" \
  --mac-device "$MAC_RDMA_DEVICE" --peer-device "$PEER_RDMA_DEVICE" \
  --peer-gid-index "$PEER_GID_INDEX" --path-mtu 1024 --ndp-state auto \
  --payload-bytes 4096 --mac-cq-map 2 --mac-user-post 1 --mac-user-bf 64 \
  --mac-latency --peer-latency --output results/latency-4096-mtu1024-bf64.json

python3 validation/runners/latency_summary.py results/latency-4096-mtu1024-bf64.mac-latency.csv
python3 validation/runners/latency_summary.py results/latency-4096-mtu1024-bf64.spark-latency.csv
```

Repeat with `--payload-bytes 1024`, use a fresh output name for every run, and repeat each configuration before comparing it. The summaries report the median, p95, p99, maximum and sample count; keep every sample. This measures one operation at a time, not sustained throughput: for that use `validation/bandwidth/run_bw.py`, and do not derive a rate from latency, from the port's 100 Gb/s or from a TCP `iperf3` run.

## Removal and recovery

Stop all RDMA applications and shut down before disconnecting the enclosure. Boot without it attached. Do not test live unload or cable removal while work queues or memory mappings exist; those hardware lifetime checks remain outstanding.

To remove this installation, move its installed components out of the loader's directories and ask macOS to rebuild its collections:

```sh
sudo /bin/bash <<'SH'
set -euo pipefail
saved=$(/usr/bin/mktemp -d '/Library/Application Support/realmlx5-removed.XXXXXX')
for item in /Library/Extensions/RealMLX5CX5Native.kext /usr/local/lib/rdma/librealmlx5-rdmav34.so /etc/libibverbs.d/realmlx5.driver \
            /usr/local/bin/realmlx5 /usr/local/share/man/man8/realmlx5.8 /usr/local/share/zsh/site-functions/_realmlx5; do
  if [ -e "$item" ]; then /bin/mv "$item" "$saved/$(/usr/bin/basename "$item")"; fi
done
printf 'Removed files saved in: %s\n' "$saved"
/usr/bin/kmutil install --update-all
SH
```

Follow any approval/restart request, and verify the realmlx5 bundle identifier is absent from `kmutil showloaded` after restarting. If a matching KDK is required, install the exact matching kit instead of forcing a collection rebuild. To roll back an older realmlx5 version, use the backup created at installation and restore its kernel extension, provider and configuration together through the same approval/restart process.

Once the experimental extension is removed, return to Recovery, run `csrutil enable`, and restore your previous startup security policy; choose Full Security if no other third-party kernel extension needs Reduced Security. If you also want to undo the separate Apple RDMA opt-in, run `rdma_ctl disable` there, then restart. Leave that opt-in enabled if other RDMA software still uses it.

If normal startup fails, power down, disconnect the enclosure and use Recovery or Safe Mode to remove the experimental installation. Avoid unverified live-unload commands or repeated power cycling with active RDMA work.
