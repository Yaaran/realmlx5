# Provenance and dependencies

realmlx5 started from the native driver of [MCDMA](https://github.com/ashhart/MCDMA), which was developed by Ash Hart and is licensed under Apache-2.0. That driver was the starting point and gave this project the core of its RDMA support. This project began from MCDMA's source at its commit c07ca4e; everything since is this project's work. realmlx5 keeps the Apache-2.0 license, and [NOTICE](NOTICE) states what was changed. This source tree contains the native kernel driver, the userspace provider, shared encoders, the libraries in `lib/` and regression tests; it does not bundle the earlier DriverKit project or unrelated firmware research. The link daemon, fabric library and command-line tool that MCDMA ships alongside its driver are in the separate mcdma2 repository.

The implementation depends on Apple SDK headers, Apple's installed IORDMAFamily/librdma interfaces and a Linux rdma-core/libibverbs peer. Those dependencies are not covered by this repository's Apache-2.0 grant and are not redistributed here.

The project records public mlx5/NVIDIA command and queue formats, and build-specific observations of Apple's RDMA interfaces. Public interface names and ABI declarations are compatibility information; they are not a claim that realmlx5 or MCDMA owns those interfaces. Apple SDKs, kernel collections, extracted Apple executables and vendor firmware are not included.

Public references used in this work include [Apple XNU](https://github.com/apple-oss-distributions/xnu), [rdma-core](https://github.com/linux-rdma/rdma-core) and NVIDIA's adapter programming documentation. No MelonDMA source is intentionally included in this release preparation. Preserve any third-party copyright notices if new externally sourced material is introduced, and record its origin and license before merging it.

`lib/dr` contains source files of rdma-core 66.0, unchanged, under the OpenIB.org BSD license of its dual license; `lib/dr/PROVENANCE` lists them, the release archive and its SHA-256. `lib/devx` was written for this project and is BSD-3-Clause.

The source inventory and detailed publication audit are maintained outside the release tree. This document records the declared origin and dependencies; it is not a completed independent copyright or legal audit of every line.
