# Security and experimental status

realmlx5 is experimental kernel and DMA code. It makes no claim of production hardening. Install it only on a machine whose users you trust.

## What installing it changes

- The kernel extension is ad-hoc signed and the package is unsigned. Loading the extension needs Reduced Security with user management of kernel extensions, and System Integrity Protection disabled (`csrutil disable`). Both weaken the whole Mac, not only this driver. `docs/install.md` has the steps and how to restore the settings; authenticated-root protection stays on.
- The RDMA code reads Apple's structures at fixed offsets. On the macOS 27 builds named in `driver/abi/apple_build_ids.h` those offsets were compared with Apple's RDMA family; on any other macOS 27 build the driver still loads (`RealMLX5BuildAudited = No`) and a moved field shows as a kernel panic. Other major versions of macOS are refused.

## What a local user can do

- Any local account can open the RDMA devices through Apple's RDMA library, register its own memory and create queues. With user queues and BlueFlame enabled (the documented flags) a process maps its queues and a doorbell page and posts to the card without a system call.
- Any local account can open the driver's command channel and create RDMA objects through it. Ethernet objects, rules, settings and flow steering, which can take or redirect a port's traffic, are kept for root and administrators. Settings that affect every user of the device (`realmlx5 set`) need administrator privilege.
- The card reads and writes a process's registered memory by DMA, through the system's IOMMU, for as long as the registration lasts. With on-demand paging the driver maps pages when the card asks for them.

## Not validated

- Isolation between processes beyond what `validation/mac/qp_isolation_check.c` tries (`docs/hardware-validation.md`): it covers queue pairs and completion queues, not every kind of object a command channel can make.
- Removing the enclosure and sleep were run a few times on the lab Mac (`docs/hardware-validation.md`), not soaked. Sleeps with a command-channel holder ran: a DevX receive holder, the DPDK port's daemon, and a thread writing a doorbell page without pause. A sleep while such a port carries frames at a high rate was not run.
- Installation and removal on a Mac that never had realmlx5 ran once, on one MacBook Pro (`docs/hardware-validation.md`); the uninstaller script as it now stands, which also asks macOS to rebuild its extension collection, has not been run end to end.
- Any card other than the ConnectX-5 Ex MCX516A-CDAT.

## Reporting

Do not post credentials, memory dumps, kernel collections, private logs or working remote-access details in public issues. The project has no published home yet; a private reporting channel must be set up on the hosting repository before a public release.
