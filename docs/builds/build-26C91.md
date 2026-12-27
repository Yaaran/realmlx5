# macOS 27.3.1, build 26C91: interface comparison against 26B131

Build `26C91` (macOS 27.3.1) was compared with build `26B131` (macOS 27.2.1) for
the Apple interfaces `tools/compare-apple-build.py` inspects, using a kext built
with the managed Ethernet interface and software LRO. The mechanical checks
found no incompatibility, so `26C91` joins the build allowlist. The entry was
added on the interface comparison alone; the hardware check below followed.

## Hardware check, 2026-12-22

On a Studio updated to `26C91`, a managed two-port lab build with this
allowlist attached to both functions of a ConnectX-5 Ex. `--userspace` passed
on the running host (no private `libibverbs` export missing, all seven
offsets found), and the running kernelcache matched the compared one with no
differing `IORDMAFamily` function. Four-way byte-verified transfers passed in
kernel, direct and BlueFlame-64 modes on each port, against a different Linux
peer per port, with 4 KiB payloads at path MTU 4096. One Ethernet MTU change
each way on one port succeeded. This is a short functional check, not
sustained-load, lifecycle or performance acceptance.

## How it was compared

```sh
python3 tools/compare-apple-build.py \
  --old <boot kernelcache of the running 26B131 Mac> \
  --new https://updates.cdn-apple.com/2026FallFCS/b4fd2908-58c9-4027-b19b-0a631089ba22/UniversalMac_27.3.1_26C91_Restore.ipsw \
  --member kernelcache.release.mac17j \
  --kext <RealMLX5CX5Native.kext> --out results/abi-26C91 --userspace
```

`--member` selects the kernelcache for the target Mac. The tool now also
resolves imports against `IONetworkingFamily`, which the managed Ethernet build
links.

## Results

| Check | 26B131 | 26C91 |
|---|---|---|
| Kext imports resolved (kernel, IORDMAFamily, IOPCIFamily, IONetworkingFamily) | 676 of 686 | 676 of 686, same ten unresolved |
| Exports removed | n/a | 53, none imported by the kext |
| `_ib_alloc_device` size check (`sizeof(ib_device)`) | `> 0x9a7` | `> 0x9a7` |
| Device-op call sites (pointer offset, PAC discriminator) | 167 | 163 |
| `IORDMAFamily` functions differ once relocated addresses are masked | n/a | 54 of 1,185 common |
| Imported `IONetworkingFamily` functions that differ | n/a | 0 of 186 |
| Imported `IOPCIFamily` functions that differ | n/a | 0 of 4 |
| Imported kernel functions that differ | n/a | 16 of 445 |

The ten unresolved imports are the `_RESERVED` padding slots of
`IONetworkInterface` and `IONetworkController`, on both builds.

The four call sites that disappeared and the one that appeared are IOKit
virtual calls, not `ib_device` operations: four were in the removed
`IORDMACMUserClient::start` and `IORDMACM::newUserClient`, and the new one is in
`IORDMAInterface::stop`.

`ifnet_set_offload`, `ifnet_offload`, `ifnet_set_mtu`, `ifnet_set_tso_mtu`,
`ifnet_set_capabilities_enabled`, `ifnet_set_capabilities_supported` and
`ifnet_capabilities_enabled` are instruction-identical once relocated addresses
are masked.

## Reviewed differences

- The connection manager moved from the `IORDMACM` and `IORDMACMUserClient`
  IOKit classes to a device node (`ucma_dev_open`, `ucma_dev_ioctl` and
  related). All 53 removed exports belong to those classes or to `ucma_open`,
  `ucma_close` and `ucma_write`. The kext imports none of them.
- `IORDMAInterface` gained `tryGetIBDevice()` and `putIBDevice()`.
  `IORDMAFamilyUC::start` takes a counted reference on the `ib_device`, and
  `MemoryMap`, `MemoryUnmap`, `BindInterface`, `IORDMAIoctl`, `IORDMAWrite` and
  `clientMemoryForType` return an error when the client holds no device.
- `registerIBInterface` and `unregisterIBInterface` take a new lock in the
  interface's private storage, whose fields moved by eight bytes. Their
  signatures are unchanged and the kext never reads that storage.
- `IORDMAFamilyUC::start` and `ucma_dev_open` call a new
  `IORDMAIsEnabledInNVRAM`.
- `create_qp` and `__ib_create_cq` only gained a call to a new shared
  `__err_ptr_errno` helper.
- Of the 16 differing kernel imports, `ifnet_input`, `ifnet_detach`,
  `IOService::attach` and `IOMemoryDescriptor::doUnmap` differ in a global
  offset or a line-number constant, and `IOMemoryDescriptor::dmaCommandOperation`
  gained a panic on an out-of-range value.

## Not covered

- The remaining changed `IORDMAFamily` bodies and the other 11 differing kernel
  imports were not read in full.
- No sustained-load, lifecycle or performance acceptance was run on `26C91`.
- While a kext without this entry was installed on `26C91`, it loaded without
  attaching and Apple's `AppleEthernetMLX5` DriverKit driver claimed the card.

## Removal

To withdraw `26C91`, remove it from `verified[]` in
`driver/abi/apple_build_ids.h`, from `valid[]` in `tests/unit/test_apple_build_ids.c`
and from the list in `tools/install-native.sh`, then rebuild. The mcdma2 repository keeps its own copy of the list in
`cli/tools/make-driver-package.sh`.
