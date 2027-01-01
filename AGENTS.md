# realmlx5 agent instructions

Use this file when a user asks you to prepare, install, inspect or test realmlx5. It started from the MCDMA driver (https://github.com/ashhart/MCDMA), whose commit c07ca4e was the starting point and gave it the core of its RDMA support; realmlx5 has no published home yet. Read `README.md`, `docs/install.md` and `docs/hardware-validation.md` before changing the target Mac. Read `docs/architecture.md` before editing driver code.

## What this project does

realmlx5 supplies a native macOS kernel extension and userspace verbs provider for a ConnectX-5 Ex in a Thunderbolt PCIe enclosure. It attaches to ConnectX-4, 4 Lx, 5, 5 Ex, 6, 6 Dx, 6 Lx and 7 cards in Ethernet mode (`pci_devices` in `driver/common/cx5_protocol.hpp`), but only the ConnectX-5 Ex MCX516A-CDAT has been run: say "untested" for any other card, and report what its firmware refuses rather than calling it supported. An MTU change examines both functions when both are this driver's and the one function alone otherwise (`docs/macos-ethernet.md`); the second case has not been run on a card. It makes each port an ordinary macOS Ethernet service that also carries RoCE v2, and provides RDMA between registered host memory on an Apple Silicon Mac and a Linux RDMA peer.

The lab uses one Mac Studio (Mac17,15, Apple M5 Ultra, 256 GB) on macOS 27.3.1 build `26C91`, an OWC Helios 5S Thunderbolt 5 enclosure and a ConnectX-5 Ex MCX516A-CDAT with firmware 16.28.2006. Both ports of the card and four DGX Sparks are on one MikroTik CRS804-4DDQ switch; each port negotiates 100GBASE-CR4. The Thunderbolt PCIe tunnel, not the 100 Gb/s port, bounds throughput, and the two ports share it: about 50 Gbit/s of RDMA into the Mac and 39 to 48 Gbit/s out, as `docs/architecture.md` records with its conditions. These are host-memory measurements.

Software that only uses RDMA through verbs (the link daemon, the fabric library and the `mcdma2` command-line tool) is in the separate **mcdma2** repository, which also started from MCDMA. That repository is historical and is not in use: this repository does not depend on it, and nothing here is tested against it or held back for it. Do not run tests that abort or crash a process on purpose on an owner's Mac, because macOS shows a crash dialog for each; the lifecycle torture's abort mode belongs on Linux.

## Prepare everything possible before asking the owner to act

1. Work from the user's chosen checkout or clone the repository into a new directory. Inspect the existing directory before cloning; do not overwrite someone else's checkout or reset uncommitted work. Record the commit and working-tree state. Read downloaded scripts before executing them.
2. Identify the actual target Mac and Linux peer. The agent's own execution host may be a different MacBook. Use already authorized connections; ask only for missing host selection or access details. Never copy SSH private keys or credentials into this repository.
3. Inspect the target Mac with read-only commands: `sw_vers -buildVersion`, `uname -m`, `xcode-select -p`, `xcrun --sdk macosx --show-sdk-version`, `rdma_ctl status`, `csrutil status`, `csrutil authenticated-root status`, `kmutil showloaded --list-only --variant-suffix release`, `ioreg -r -c RealMLX5CX5Native -l`, and `ifconfig -a`. Inspect the physical enclosure/NIC in System Information if attachment is uncertain. Inspect `systemextensionsctl list` for an older realmlx5 DriverKit installation before attempting PCI ownership.
4. Confirm macOS 27, the macOS 27 SDK, Python 3 and Apple RDMA headers/library for this recipe. The driver runs on any macOS 27 build. The builds named in `driver/abi/apple_build_ids.h` are the audited ones, whose RDMA family was compared with `tools/compare-apple-build.py`; on any other macOS 27 build the registry shows `RealMLX5BuildAudited = No` and the installer warns. The RDMA code reads Apple's structures at fixed offsets, so on an unaudited build tell the owner before installing that a moved field shows as a kernel panic, not a clean failure, and run the comparison if the kernel collection is available. Add a build to the audited list only after that comparison; if a build moves an offset, the fix is a table of offsets chosen by build in that header, not a guess. Another major version of macOS is refused: do not remove that check, and do not replace Apple's RDMA library to make a check pass. If an SDK or matching KDK is missing, identify the exact download and sign-in action required; do not redistribute Apple SDKs or kernel collections.
5. Run `python3 tools/build.py test`, then `python3 tools/build.py native` on a suitable development Mac. Both run the CMake build in `build/` (`cmake --build build --target check`, `cmake --build build`); the kernel objects are compiled by the explicit commands in `driver/CMakeLists.txt`, which are the driver's ABI: do not let a generator choose those flags. Preserve command output privately. Inspect generated version, architecture and dependencies; an offline test is not hardware acceptance.
6. Prepare the enabled copy in `local/install/` using the installation guide (`cmake --build build --target candidate`, or `bash tools/candidate.sh build NAME=VALUE ...` for other settings, does those steps and writes `local/install/manifest.json`), set the three documented personality flags, ad-hoc sign the copy and verify its signature. Do not alter the default-disabled build as a shortcut. Preserve any pre-existing candidate before making a new one. Record its UUID and provider SHA-256, then run `bash tools/install-native.sh --check` on the target Mac. Inspect the installer before invoking it.
7. On the peer, identify the ConnectX-7 port on the Mac's network using `rdma link`, `ip -br link`, `ibv_devinfo` and its GID attributes. Leave the separate inter-Spark link alone. Build `validation/verbs_peer.c` with the documented Linux dependencies. Determine the actual MAC-derived link-local GID and RoCE v2 index rather than assuming the lab's index or device names.
8. Assemble the exact commands for this owner's observed interfaces and paths in an ignored `local/` file. The Mac port is an ordinary `enN` service that the owner configures in System Settings → Network; read `docs/macos-ethernet.md`.

Run independent read-only checks and preparation while waiting for owner input. Do not claim that the driver is installed, loaded, active or measured when only a candidate exists. If hardware or SDK access is missing, finish the independent preparation and state precisely which checks remain unavailable.

## Owner actions and installation

Respect the user's authorization already given in the current session. Preparing source, building, inspecting and making a local candidate need no repeated permission request. Recovery changes, extension approval and administrator authentication may require the owner to act physically or in macOS UI; never ask them to send a password in chat.

Before installation, provide a short, specific readiness report:

- What you found: target OS build, enclosure/NIC attachment and whether the expected SDK and driver are present.
- What you prepared: checkout revision, passing checks, signed local candidate, recorded UUID/provider hash and selected peer port.
- Exactly what the owner must do next, omitting steps they have already completed and you have verified.
- How to reverse the installation, using the guide and the backup location printed by the installer.

For this development recipe, Recovery actions are to select Reduced Security, allow user-managed kernel extensions, run `rdma_ctl enable`, and apply the documented separate `csrutil disable` development exception. Leave authenticated-root protection enabled. Explain the reduced protection and restoration procedure before asking for the security change. Do not claim those exceptions are requirements for Apple's built-in RDMA or a properly signed production driver.

Once installation is requested and prerequisites are satisfied, use `sudo /bin/bash tools/install-native.sh --install` through the user's authorized terminal/session. `tools/make-pkg.sh` builds an installer package from the same candidate; it has upgraded the lab Mac once but has no fresh-machine check, so prefer the script. The script preserves the previous realmlx5 installation. Let the owner enter any administrator password locally. Follow macOS's actual approval/restart request; do not repeatedly reinstall while approval is pending. Never create broad passwordless-sudo rules to make setup easier.

Stop RDMA jobs and follow the guide's shutdown/disconnection steps before changing a driver or attachment. Do not unload a live experimental driver or remove a card with mapped pages as part of routine setup. Do not modify vendor firmware or Apple's built-in Ethernet driver. Do not reboot a remotely used machine without the owner's authorization.

## Resume after the owner returns

1. Recheck the loaded native version and UUID against the candidate you prepared. A zero installer exit or a finished reboot does not prove the intended driver is running.
2. Resolve the port's `enN` name again by its actual MAC; names can change across restarts. Confirm macOS restored its addresses. Run the native checker with `--require-gid`.
3. Inspect the wired CX5 port for an active RoCE v2 GID. Unused Thunderbolt `rdma_enN` devices and an unplugged second CX5 port may remain down. Do not report failure or success based on an unrelated port.
4. Run four-way byte-verifying tests in kernel mode, then direct mode, then BlueFlame-64 mode, using the explicit arguments in `docs/install.md`. Require the runner's success result and requested mode markers. Stop and preserve the error if transfer, completion, cleanup or identity checks fail.
5. Only after correctness passes, and if the user requested performance testing, use the latency command in `docs/install.md` for both initiators, with fresh output filenames, 1 KiB and 4 KiB payloads and repeated runs. Keep all samples and report median and tails. This test does not measure sustained link bandwidth; do not invent a throughput figure from latency, the 100 Gb/s port rate or TCP `iperf3` results. Report the negotiated link rate you observe rather than assuming it.

## Completion report

Say whether the outcome is preparation only, installed, loaded, port active, byte-verified RDMA or measured latency. Give the exact remaining owner action if blocked. Distinguish physical attachment problems, missing GIDs, OS approval, unaudited macOS builds, untested cards and transfer failures rather than calling all of them a driver problem.

Record private setup details and raw logs under ignored `local/` or `results/`, never in tracked documentation. Raw test output can contain hostnames, memory-region addresses and access keys. Do not publish it without a separate review.

## Changes and publication

Keep the repository focused on the driver, the userspace libraries shipped with it (`lib/devx`, BSD-3-Clause; `lib/dr`, rdma-core's steering engine under its OpenIB.org BSD license), build/setup tools and validation. The files in `lib/dr/src/dr` and `lib/dr/src/include` are rdma-core's and stay unchanged: a change there is listed in `lib/dr/PROVENANCE`, and no file in `lib/` is relicensed. Retain the original source provenance, the NOTICE file, the credit to upstream MCDMA and the Apache-2.0 license. Do not incorporate MelonDMA code or erase third-party attribution. Preserve tests for resource lifetime, DMA isolation, completion correctness and timeout behavior when optimizing.

Run the relevant offline tests for code changes, and distinguish those results from hardware checks. A change to the installer or restore helper requires a documented fresh-machine hardware check before claiming that installation route is validated.

Do not push or create a release merely because setup succeeded. When publication is requested, inspect the entire candidate tree, hidden files, images and metadata, history, commit identities and destination for private information, secrets, generated junk and licensing issues. Upstream credit “Ash Hart” and the upstream repository URL are intentionally public; private paths, account credentials and hardware addresses are not. Resolve findings before uploading.

## First-time user setup

For a new Studio/Spark installation, [install.md](docs/install.md) is the canonical command recipe for the driver. The user guide, agent setup runbook and setup-record template are in the mcdma2 repository (`docs/user-guide.md`, `docs/agent-setup.md`, `docs/examples/setup-record.md`), which is historical and no longer kept up: where they differ from this repository, this repository is right. Keep a completed setup record in ignored `local/`.
