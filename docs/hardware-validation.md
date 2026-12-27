# Hardware validation

How a result on real hardware is qualified. The offline tests (`cmake --build build --target check`) need no card and prove nothing about one.

## Before any timing

1. **Know what is loaded.** Record the kernel extension's UUID, the macOS build, the SDK, the provider library's SHA-256, the card's identity and firmware, the link each port negotiated, the Ethernet MTU and the RDMA path MTU. A finished install or restart does not show that the intended build is running: compare the loaded UUID with the one recorded for the build.
2. **Find each port again.** Resolve each interface from its hardware address after every restart; `enN` numbers change.
3. **Require a real address.** `build/cx5-native-check --require-gid` must report the wired port active with a RoCE v2 GID. An unplugged second port, and the Thunderbolt `rdma_enN` devices macOS lists, may stay down and are not the port under test.
4. **Verify bytes in all four directions.** `validation/runners/native_cross_host.py` runs WRITE and READ initiated from each side and compares the payload. Run it with kernel posting, then direct posting, then BlueFlame-64, each into its own result file. A missing mode marker or a failed transfer fails that mode.

Only then measure, with identical clients, payloads, queue depth and warm-up on both sides, repeated runs, and every sample kept. Report the median and the tails, and the link rate that was observed.

## What a measurement does and does not show

- The latency check measures one 1 KiB or 4 KiB operation at a time, from submission to the completion the application sees. It is not one-way wire latency and not a throughput figure.
- Sustained throughput is its own measurement (`validation/bandwidth/run_bw.py`). Do not derive it from latency, from the port's 100 Gb/s rate or from a TCP `iperf3` run.
- The Thunderbolt PCIe tunnel bounds throughput, and the card's two ports share it.

## The feature checks

Each program in `validation/mac/` exercises one area against a Linux peer and prints a named line per check; most build on Linux as the peer. `validation/verbs_peer.c` is the peer for the byte-verifying and latency runs.

| Program | Area |
|---|---|
| `cx5_native_check` | Discovery, port state and address table |
| `user_queue_check`, `cq_map_check` | A process's mapped queues and their protection. `cq_map_check` ends a child process on purpose, which puts up a macOS crash dialog |
| `verbs_extras_check` | Zero-length messages, immediates, `ibv_query_qp`, async events, the error state |
| `verbs_window_check` | Inline data, multi-entry requests, memory windows, re-registration |
| `verbs_xrc_check`, `verbs_dc_check`, `verbs_ud_check`, `verbs_uc_check` | The XRC, DC, unreliable-datagram and unreliable-connected transports |
| `verbs_wait_check` | Completion channels and the descriptor for an event loop |
| `verbs_raw_check`, `verbs_devx_move_check` | Queues posted and polled through `mlx5dv_init_obj`, and DevX calls on verbs objects, as UCX uses them |
| `devx_check`, `devx_frame` | The command channel: commands, memory, queues, frames, flow rules |
| `object_limit_check` | The per-process and per-device object limits |
| `lifecycle_client` with `runners/lifecycle_torture.py` | Process exit and termination during traffic. Its abort mode crashes a process on purpose and belongs on Linux |

[architecture.md](architecture.md) records, section by section, what each check found on the lab card and when.

## Cards

The driver attaches to ConnectX-4, 4 Lx, 5, 5 Ex, 6, 6 Dx, 6 Lx and 7 in Ethernet mode (`pci_devices` in `driver/common/cx5_protocol.hpp`). Only the ConnectX-5 Ex MCX516A-CDAT has been run. For any other card, report what its firmware refuses; do not call it supported. Some paths still expect a two-port card: an MTU change needs both functions.

## Removal, sleep and wake

Run on the lab Mac on 2026-12-27, a few times each, not as a soak.

- **Unplugging the enclosure.** Idle, and with four queue pairs writing at about 55 Gbit/s over 64 MiB of registered memory: the driver detached within 100 ms, the program ended with an error on both hosts instead of hanging, and after the cable went back both ports returned with their addresses, nothing left registered, and byte-verified RDMA passed. Shutting programs down first is still the safer order.
- **Sleep and wake, with no program on the card.** The card is unreachable while the Mac sleeps, and a register access then stops the machine. On the notice that the system will sleep the driver resets the function (the reset `realmlx5 recover` uses), which ends register access and DMA; after the wake the port is ended and matched again, as Linux unloads and reloads the device across a suspend. The ports were back about two seconds after the wake.
- **Sleep while a program has an RDMA device open.** Apple's RDMA family holds a system sleep preventer for as long as a process has a device open: `pmset sleepnow` did not sleep the Mac under a running transfer, which finished without an error. Queues and registrations do not survive a sleep that does happen, and the port waits for their processes to close before it restarts.
- **Wake on LAN.** The driver has it (`realmlx5 wol`, with the commands Linux uses), but the lab card offers none: its capabilities name no wake mode, and its non-volatile configuration reports the magic packet as not supported for either port (`nv_wol_cap`; NVIDIA's database notes that it needs circuitry on the card). The path that sleeps with a wake mode set has therefore never run.

- **Sleep while a process holds the card through the command channel alone.** Such a process (DevX with no verbs device, as DPDK holds the card) holds no sleep preventer, so the Mac sleeps. Run once, with a receive queue, its steering rule and a mapped doorbell page in the process: the Mac slept and woke, the process ran on to its end without an error it could see, and both ports restarted once it had closed and the Mac was fully awake. A UCX transfer over DevX queue pairs also opens a verbs device, so it is covered by Apple's preventer and the Mac stayed awake.

The first sleep tried, before the reset was in, stopped the machine with Apple's Thunderbolt IP driver in the backtrace (a second Mac was attached). The address in the report is this card's second function, at its completion-queue doorbell: the same write as above, reported late at another driver's next register access. A sleep with a second Mac attached has not been repeated since.

## Isolation between processes

`build/qp-isolation-check` (2026-12-27, lab card): one process exchanges verified messages on two queue pairs while a second tries to reach them by number. The card itself ignored 131,072 doorbells written for the victim's send queues on another process's doorbell page, refused an RDMA write with the victim's memory key, and refused a send queue that named another channel's completion queue. It did not refuse a read or a change by number: before the fix one command channel read and re-moderated another channel's completion queue and moved a verbs queue pair of another process to error. The kernel now lets a channel read or change only an object that channel made (`user_command_names_object`), as Linux checks a DevX modify or query against the object's handle; with that, every attempt was refused and the victim finished clean. A destroy was always by the kernel's own record.

## Not validated

- Installation on a Mac with no earlier realmlx5 by `tools/install-native.sh`. The package was run once on such a Mac (2026-12-27, a MacBook Pro Mac17,11 on macOS 27.3 build 26C62, the lab enclosure and card moved to it): the first package left the card with Apple's Ethernet driver, because the driver's start still asked for an audited build; with that fixed the driver attached to both functions after the restart, both ports came up, and the kernel, direct and BlueFlame-64 byte-verified checks passed on both ports against two Linux peers, as did `devx-check` and `shim-check`. Removal there: the uninstaller removed every installed file, but after a restart the driver was still loaded from macOS's auxiliary kext collection; `sudo kmutil rebuild`, approved, and a second restart removed it and Apple's driver took the card. The uninstaller now runs that rebuild itself; that version has not been run end to end. Run from Installer instead of Terminal, the rebuild's approval names root and cannot be answered.
- A sleep while a command-channel process is sending or receiving frames at a high rate. Run once (`build/sleep-check`, 2026-12-27): a process holding a port through the DevX library with a thread writing its doorbell page without pause, 1.7 thousand million writes across a sleep and wake. The library replaced the page with plain memory at the sleep notice; the writer never stopped or faulted, the channel's commands failed with ENODEV, one removal event arrived, the address stayed writable after the close, and both ports restarted. The queues behind such doorbells were not there in that run.
- Isolation for kinds of object the check does not make (receive and send queues of another channel, TIR, general objects): the same kernel rule covers them, and only its unit test has run.

## Handling results

Raw runner output contains hostnames, paths, addresses and the keys of the test's registered regions. Keep it in the ignored `results/` or `local/` directories and review it before sharing any of it.
