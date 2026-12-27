# macOS 27.3, build 26C62

Compared on 2026-12-27 with `tools/compare-apple-build.py`, the boot kernelcache of a MacBook Pro (Mac17,11) on 26C62 against that of the lab Mac Studio on the audited 26C91, for the 1.0rc kernel extension.

| Check | Result |
|---|---|
| Kext imports resolved (kernel, IORDMAFamily, IOPCIFamily, IONetworkingFamily) | 725 of 735 on both, the same ten unresolved |
| Kernel and family exports the kext uses | none removed, none added |
| IOKit and libkern classes compared | 39, no difference |
| `sizeof(ib_device)` check in `_ib_alloc_device` | `> 0x9a7` on both |
| Calls through a device-op pointer in IORDMAFamily | 163 on both |
| IORDMAFamily functions | 1,197 in common, none differs, none only in one build |

The ten unresolved imports are the `_RESERVED` padding slots of `IONetworkInterface` and `IONetworkController`, as on every build compared so far (`build-26C91.md`).

The userspace half (`--userspace`, Apple's `libibverbs` against the provider's offsets) has to run on the Mac itself and was not run for this build. What ran on the hardware is in `docs/hardware-validation.md`.
