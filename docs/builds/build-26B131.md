# macOS 27.2.1, build 26B131: interface comparison against 26A428

Build `26B131` (macOS 27.2.1, Darwin 27.2.0, `xnu-13432.41.4~25`, arm64e `T6050`)
was compared with the validated build `26A428` for the Apple interfaces
`tools/compare-apple-build.py` inspects. The mechanical checks found no
incompatibility, so `26B131` joins the build allowlist. This is an interface
comparison only; no transfer was run on `26B131` hardware before the entry was
added.

## Why

On `26B131` an installed 0.1.18 kext would load but not attach:
`supported_build()` is false, so `Transport::attach()` returns
`kIOReturnUnsupported` (`driver/kext/kernel_transport.cpp`) and no `RealMLX5CX5Native`
instance appears. The allowlist in `driver/abi/apple_build_ids.h` is the only gate,
shared by the kernel backend and the userspace provider
(`driver/provider/user_provider.c`).

## How it was compared

```sh
python3 tools/build.py native
python3 tools/compare-apple-build.py \
  --old https://updates.cdn-apple.com/2026FallFCS/afcfc88e-bbe6-44bf-a5da-07c56eebc06c/UniversalMac_27.0_26A428_Restore.ipsw \
  --new <boot kernelcache of the running 26B131 Mac> \
  --kext build/RealMLX5CX5Native.kext --out results/abi-26B131 --userspace
```

`--new` was the boot kernelcache from
`/System/Volumes/Preboot/<volume>/boot/<hash>/System/Library/Caches/com.apple.kernelcaches/kernelcache`
of a running Mac Studio M5 Ultra on `26B131`.

## Results

| Check | 26A428 | 26B131 |
|---|---|---|
| Kext imports resolved (kernel, IORDMAFamily, IOPCIFamily exports) | 409 of 409 | 409 of 409 |
| Exports removed | n/a | 0 |
| Exported methods of the 26 IOKit/libkern classes the kext names | identical | identical |
| `_ib_alloc_device` size check (`sizeof(ib_device)`) | `> 0x9a7` | `> 0x9a7` |
| Device-op call sites (pointer offset, PAC discriminator) | 167 | 167, same pairs |
| `IORDMAFamily` functions differ once relocated addresses are masked | n/a | 59 of 1,227 common |
| `libibverbs` private symbols the provider calls (running host) | n/a | all exported |
| Provider static-assert offsets found in `libibverbs` (running host) | n/a | all seven |

The two pinned VM-map imports resolve in the 26B131 kernel with identical
mangled signatures:

    __ZN18IOMemoryDescriptor5doMapEP7_vm_mapPyjyy
    __ZN18IOMemoryDescriptor7doUnmapEP7_vm_mapyy

Of the 409 kext imports, 392 resolve against the bare kernel symbol set and the
remaining 17 against `IOPCIFamily`/`IORDMAFamily`/`ib_*`, as expected.

## Reviewed differences

59 `IORDMAFamily` functions differ; 35 of those only in line-number constants.
The remaining bodies are implementation changes between 27.0 and 27.2. Two
touch the kext's call path:

- `IORDMAInterface::registerIBInterface` adds a single store at offset 0 of the
  passed `ib_device` and two line-number constants; it does not change any
  signature the kext imports.
- `IORDMAFamilyUC::BindInterface` adjusts its `IOReturn` (0xe00002c0 instead of
  0xe00002bc when the result equals 2) and zeroes one caller byte; no ABI the
  kext depends on changes.

The remaining reviewed functions are internal address-resolution, timer, uobject
and DMA helpers (`_addr_resolve`, `_darwin_dma_alloc`, `_mod_timer`,
`_ib_modify_qp`, etc.). None of them is an exported contract the kext's import
set relies on, and `sizeof(ib_device)` and the device-op call sites are
unchanged.

## Not covered

- No byte-for-byte comparison of the kernel or `IOPCIFamily` was made.
- No four-way transfer, sustained-load, lifecycle or performance test was run on
  `26B131`; this entry records an interface comparison, not hardware acceptance.
- `--userspace` checks the running host's `libibverbs` exports and offsets; it
  does not compare the userspace implementation between builds.
- The original unattributed panic and the open mapped-page removal questions are
  not addressed by this comparison.

## Removal

To withdraw `26B131`, remove it from `verified[]` in
`driver/abi/apple_build_ids.h` and from `valid[]` in
`tests/unit/test_apple_build_ids.c`, then rebuild. A kext that already accepted the
build at load time must be reinstalled or unloaded per the removal section of
`install.md`.
