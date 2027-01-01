# Virtual functions (SR-IOV)

Status: built and run on the lab's card. `realmlx5 sriov` makes up to six virtual functions on the card's first port, for this Mac, for a virtual machine or for nobody, and the same driver runs one on the host and in a macOS guest. This page keeps the order in which that was worked out: the design first, as it was written before anything ran, then what each round on the card found. Where the design and the findings differ, the findings are what the driver does. [Known bugs](#known-bugs) are at the end.

The aim: several virtual functions (VFs) on one physical function (PF), the card's embedded switch forwarding between the port and the VFs by destination address, so that each VF can be given to a virtual machine of its own.

## What is in the driver

There is one build of the driver and this code is in it (it was a separate build until 2026-12-30).
Nothing here runs unless virtual functions are asked for with `realmlx5 sriov`; a Mac that never
asks has none. Ones that are made and that nothing claims (no passthrough driver installed) sit
unused until they are removed or the Mac restarts.

- `driver/abi/realmlx5_sriov.h`: readers for the firmware capabilities, the PCI SR-IOV capability and the card's stored configuration, and encoders for the firmware commands of the design. C and C++, no IOKit. `tests/unit/test_sriov.c` checks every layout against the offsets of Linux's `mlx5_ifc.h`.
- At start the driver publishes, per port: `RealMLX5CapEswitch` and `RealMLX5CapEswitchFlowTable` (capability pages 9 and 8, queried only when the general page says `eswitch_manager`, as Linux does), `RealMLX5SriovCapability` (the 64 bytes of the PCI capability, read) with `RealMLX5SriovCapabilityOffset`, `RealMLX5PciRoutingId`, and `RealMLX5BridgeAriSupported` / `RealMLX5BridgeAriEnabled` for the bridge above the card.
- `realmlx5 sriov [enN]` prints those, reads the stored configuration through the MNVDA register (three reads; the driver allows that register for reading only) and says which of four things holds: firmware cannot, the card as configured offers none, none can be addressed below the bridge, or up to N could be asked for. `tests/unit/test_sriov_report.c` checks the conclusions.
- The driver attaches to virtual functions too, untested: their device ids (0x1014, 0x1016, 0x1018, 0x101a, 0x101c, 0x101e, as Linux's table marks them) are in `pci_virtual_devices` in `driver/common/cx5_protocol.hpp` and in `IOPCIMatch`. What differs on one, each as Linux does it: a virtual function whose host gave it no address has one made for it (from the system's identity and the function's place, so it is the same at every start, where Linux's is random); it asks for the port's administrative state and goes on whatever the card answers; and its address is written to its vport's address list, which is how the host's switch learns it. A virtual function's own id registers read all ones on the machine that owns its physical function, so there its ids are taken from the device's `vendor-id` and `device-id` properties and its presence from its class code. None of this has run on a card.
- The driver has a second personality, `RealMLX5CX5NativeVF`, which matches a device by name (`realmlx5-vf-self`) instead of by id. It is how the driver is started on one of the card's own virtual functions on the host, the nearest thing to a guest that needs no virtual machine.
- Already there and relied on: firmware page requests are answered per function id (`Hca::give_pages`, `return_pages`), which is how a VF's firmware memory is supplied by the PF; an MTU change is refused while VFs are enabled that this driver did not make (`managed_scope_evidence.hpp`, `pci_vf_enabled`, `pci_vfs_active`); a process's command channel can neither name another function's port nor make a switch table (`cx5_user_command.hpp`), so all of this is the kernel's to do.

## What Linux does

From `sriov.c`, `eswitch.c`, `esw/legacy.c`, `vport.c`, `lib/mpfs.c`, `fs_cmd.c` and `mlx5_ifc.h` of the reference tree. Facts, in the order the PF driver acts.

1. **At start.** If the general capabilities say `eswitch_manager`, read capability pages 8 (e-switch flow tables) and 9 (e-switch). If the function is a vport manager, the asynchronous event queue is made with `NIC_VPORT_CHANGE` (0x0d) in its mask. Page requests (0x0b) name a function id; 0 is the PF, 1 + n is VF n.
2. **Checks when VFs are asked for** (`mlx5_eswitch_check`, `mlx5_eswitch_enable_locked`): the port is Ethernet, the function is `eswitch_manager`, and the FDB table type is supported (`flow_table_properties_nic_esw_fdb.ft_support`). The count is bounded by the PCI capability's TotalVFs.
3. **The switch, legacy mode** (`esw_legacy_enable`). One FDB table (table type 4) with three groups: every entry but the last two matches the whole destination address; the next to last matches only the group bit of the destination; the last matches only the source port. The first FDB table created becomes the root with `SET_FLOW_TABLE_ROOT` (0x92f). Link aggregation changes are held off while this happens.
4. **Each port of the switch is enabled** (`mlx5_esw_vport_enable`), the PF's own (vport 0) first, then VFs 1..N: `MODIFY_VPORT_STATE` (0x751, op_mod 1) sets the VF's link policy, which legacy mode starts as "follow the wire" (2); the VF's address and node GUID are read from its NIC vport context; a VLAN is written to the e-switch vport context if one is set; then the port's change events are armed (`MODIFY_NIC_VPORT_CONTEXT`, 0x755, `arm_change_event` with unicast, multicast and promiscuous) and its current lists are read once.
5. **Addresses.** Each function, the PF included, writes the addresses it receives on into its own NIC vport context (the PF's network driver lists its unicast addresses, its multicast addresses and broadcast). On a change event the manager reads the list of that port (`QUERY_NIC_VPORT_CONTEXT`, 0x754, `allowed_list_type`), and for a unicast address enters it in the L2 table (`SET_L2_TABLE_ENTRY`, 0x829; not for its own) and adds an FDB entry address → port; for a group address it keeps one FDB entry whose destinations are the wire and every port that listed it. A port that asked for all multicast or promiscuous gets the entry of the second or third group, only if it is marked trusted. The event is armed again after each read.
6. **`ENABLE_HCA`** (0x104) with `function_id` 1 + n for each VF, after the switch is up. Where the card has a pool of MSI-X vectors for VFs (`num_total_dynamic_vf_msix`), each VF is given a count with `SET_HCA_CAP` for the other function.
7. **PCI**, last (`pci_enable_sriov`, in the kernel's PCI core, not in the reference tree): System Page Size, NumVFs, then VF Enable and VF Memory Space Enable in the SR-IOV control register; the VFs then exist at routing ids PF + First VF Offset + n × VF Stride, with BARs carved out of the PF's VF BARn.
8. **Per-VF settings afterwards** (`ip link set … vf`): address (`MODIFY_NIC_VPORT_CONTEXT` with `permanent_address` for the other vport, then the node GUID derived from it), link state, VLAN (`MODIFY_ESW_VPORT_CONTEXT`, 0x753: strip and insert), spoof check and VLAN enforcement (per-vport ingress and egress ACL tables, table types 3 and 2), trust.
9. **Teardown**, in this order: clear VF Enable in PCI; `DISABLE_HCA` (0x105) for each VF, last first; for each VF port disarm its events, remove its addresses and entries, set its state down; remove the PF port's entries; destroy the FDB groups and table; then wait for firmware to hand back the pages it held for the VFs.

Switchdev ("offloads") mode replaces steps 3 to 5 with a representor port per VF and rules made by the host's software switch. Nothing here needs it.

## The macOS questions

**Does macOS show a VF as a PCI device?** Not established offline, and the evidence is against it. Established: a kernel extension can read and write the SR-IOV capability of its own function (`extendedConfigRead32`/`extendedConfigWrite16` of `IOPCIDevice`), and can read another function's first 256 bytes by address (`IOPCIDevice::configRead32(IOPCIAddressSpace, UInt8)`). Established: the IOPCIFamily of macOS 27.3.1 (the binary in the KDK) has one symbol that mentions SR-IOV, the name of the capability id, and no function or string about virtual functions, NumVFs or VF BARs. A VF answers a read of its vendor id with 0xFFFF by specification, so a bus scan that looks for a vendor id (which `kernelRequestProbe` with `kIOPCIProbeOptionNeedsScan` would start) cannot find one; an operating system has to create VFs from the PF's capability, as Linux does. Inference: macOS will not create `IOPCIDevice` objects for VFs. How to establish it: the first hardware test.

**Thunderbolt: bus numbers and memory.** Established offline: VFs take routing ids after the PF's. With a First VF Offset that stays on the PF's bus, no further bus number is needed; `realmlx5 sriov` computes it. Without ARI forwarding in the bridge above the card, only functions 0 to 7 of device 0 can be reached by configuration requests, which on a two-port card leaves six; the tool prints the bridge's ARI bits. Not established: the VF BARs need N × (VF BAR size) of memory space inside the window of the bridge above the card, and macOS, not knowing of VFs, has reserved none. Whether that window has unused room, and whether IOPCIFamily tolerates a driver placing something there, only the MacBook can say: compare the bridge's `ranges`/`IODeviceMemory` in `ioreg` with the two PFs' BARs.

**Interrupts and DMA for a function macOS does not know.** Not established, and the larger risk. A VF sends DMA and MSI-X with its own requester id. Whether the IOMMU of the Thunderbolt port translates by requester id (then a VF's DMA faults unless macOS can be made to map for it) or once for everything below the port (then it works, without isolation between VFs) is not something the headers or the KDK show. Interrupt vectors are allocated per `IOPCIDevice`.

**What must not attach.** Established: see above; nothing to change.

**The stored configuration.** VFs exist only if the card's non-volatile configuration has `SRIOV_EN` set and `NUM_OF_VFS` above zero; it takes effect at the card's next start. `realmlx5 sriov` reads it (MNVDA items class 0 parameters 0x80 and 0x81, class 3 parameter 0x80, as Linux's `nv_param.c`). The same is visible without it: a PCI capability with TotalVFs above zero. **This driver does not write that configuration.** If it is off, turning it on is the owner's decision and is done with the vendor's tool on another system.

## Design

One switch per PF, legacy mode, built by the kernel on an explicit request.

**State.** In the kernel, per PF: the count; per VF its routing id, address, link policy, VLAN, trust, and whether something has claimed it; the FDB table and group numbers; the entries by address with their destination sets; the L2 table indexes in use. Planning (which entries follow from which lists) is pure code beside `cx5_lag.hpp`, tested offline; `Hca` issues the commands. Nothing is stored on the card: settings last until the driver next starts, as for the rest of the tool.

**Enabling N.** Refused unless `realmlx5 sriov` would say N can be asked for, and while an aggregate exists, an MTU change is running or the port is quarantined.

1. The event queue must already have `NIC_VPORT_CHANGE` in its mask, so a personality value (off by default) asks for it at start, as link aggregation asks for port events.
2. Create the FDB table and its three groups. Before it becomes the root, enter the PF's own traffic: its unicast address to vport 0, broadcast and its multicast addresses to vport 0 and the wire, and the last group's entry to vport 0 if the interface is promiscuous. Then `SET_FLOW_TABLE_ROOT`. (Linux fills the PF's entries after the table exists, from the PF's vport context. Entering them first is this design's choice, on the inference that the PF receives nothing between the two.)
3. For each VF: address (given, or derived from the PF's with the locally administered bit) and node GUID; link policy "follow"; arm events.
4. `ENABLE_HCA` for each VF.
5. PCI: size and place VF BAR0, System Page Size 16 KiB (the host's page size, as Linux sets it), NumVFs, VF Enable with VF Memory Space Enable, wait 100 ms.
6. From then on: page requests for functions 1..N are answered as today; a change event for a port leads to reading its lists and adjusting entries, on the driver's command thread.

Any step that fails undoes the ones before it in reverse. A command that does not answer quarantines the port as now.

**Disabling.** Refused while a VF is claimed. Otherwise step 9 of Linux's order.

**The tool**, in the style of the others (reading for administrators, changing for root, through one new checked call of the user client rather than raw commands):

```
realmlx5 sriov [enN]                        the report (exists)
realmlx5 sriov enN enable N                 make N virtual functions and the switch
realmlx5 sriov enN disable                  remove them
realmlx5 sriov enN vfs                      each: routing id, BAR, address, link, VLAN, claimed or not
realmlx5 sriov enN vf K mac ADDR | link up|down|follow | vlan V [prio P] | trust on|off
```

**What the other side needs.** Per VF: routing id, device id (from the capability), where its BAR0 is and how large, its address, its link policy; a way to claim and release it so that the PF does not remove a VF in use. If macOS shows no `IOPCIDevice` for a VF, it also needs from this driver: configuration access to the VF by address, a mapping of the VF's BAR, and an answer to the interrupt and DMA questions above. That is a larger interface than "here is a PCI device", and is the reason to run the first test before designing it.

**With the rest of the driver.**

- *The PF's Ethernet interface*: every address it receives on needs an FDB entry while the switch exists: its own, a bond's, the multicast list macOS gives it, the addresses of processes' own receive rules (`REALMLX5_DEVX_FLOW_ADD`), promiscuous mode. Each of those paths must update the table; a missed one is a silent loss of that traffic.
- *RDMA on the PF*: RoCE arrives at the PF's address and follows its entry. Nothing else changes.
- *Link aggregation*: exclusive with VFs at first, each refusing while the other exists. Linux combines them only in switchdev mode.
- *Hairpin*: its rules are in the PF's receive tables, after the switch. It would see only what the switch forwards to the PF. Untested.
- *MTU*: a port's MTU can change while the virtual functions made on it exist: the check that precedes a change counts the enabled ones against the number this driver made and refuses any other number. The change writes the port's and the physical function's own sizes and rebuilds that function's queues; it does not reset the function. A virtual function left at a larger MTU than the port now carries cannot pass frames above the port's, and had the card refused the smaller size the driver would have put the old sizes back. Run on the card (2026-12-30, three made, two of them in macOS guests, one at MTU 9000): the port went 9000 to 1500 and back, each change committed in about 0.3 s; the card accepted the smaller size; at 1500 the port carried TCP over IPv4 and IPv6 and byte-verified RDMA as it does without virtual functions, the guest's interface stayed active at its own 9000 and passed 1400-byte pings and no 8000-byte ones; back at 9000 the 8000-byte pings passed again. Nothing tells the guest that the port carries less.
- *Sleep*: remove the VFs on the way down and do not bring them back on wake; virtual machines must be stopped first.
- *Quarantine and recovery*: a reset of the PF ends its VFs. Recovery is not automatic while VFs exist, and does not bring them back.
- *Memory*: each VF's firmware pages are host memory given through the PF.

**Other cards.** Everything is gated by capability bits and by the PCI capability, not by the card's generation. ConnectX-6 and 7 are untested; on cards with a VF MSI-X pool step 6 of Linux's sequence applies and is not designed here.

## What was checked, and what was not

- Checked against `mlx5_ifc.h` and the Linux sources named above: every opcode, field offset and length the encoders write, the order of the steps, the stored configuration's item numbers and fields.
- Inferences, not checked: that a frame a VF or the PF sends to an address with no entry goes to the wire (Linux adds no such entry outside VEPA mode); that a frame from the wire with no entry is dropped; that entries may be added before the table is the root; that the table's level may be chosen freely when no entry forwards to another table.
- Only a card can say: whether firmware 16.28.2006 reports `eswitch_manager` to this driver and accepts these commands from it; whether the stored configuration has VFs on; and the three macOS questions.

## The first hardware test

Read-only until step 5. Stop at the first step whose outcome ends the question.

1. Install this build, then `realmlx5 sriov`. *Firmware "not possible"*: stop; this card as it is cannot. *"offers no virtual function"*: the stored configuration has them off; turning it on is the owner's decision. *"up to N could be asked for"*: go on.
2. Note the routing ids, the ARI line and the VF BAR words it prints.
3. `ioreg -l -w0 -r -c IOPCIDevice` around the card: the bridge above it and both PFs, their `assigned-addresses`, `ranges` and `IODeviceMemory`. Is there unused room in the bridge's memory window, and how much? *None*: VFs have nowhere to live unless the window can be changed; stop and report.
4. `log show --last 5m --predicate 'sender == "IOPCIFamily"'` once, to have the idle state for comparison.
5. Only with the owner's go-ahead, in a build made for this test: on one PF, with no firmware command at all, write NumVFs = 1 and VF Enable (not Memory Space Enable), wait 100 ms, read the VF's routing id through the PF (class code at 0x08, capability pointer at 0x34), ask IOPCIFamily to scan, look at `ioreg` again, then clear VF Enable. *The VF's configuration space answers*: requests for its id pass the tunnel. *All ones*: they do not, and nothing else can work. *A new `IOPCIDevice` appears*: macOS enumerates VFs after all, and the simple hand-over is possible. *None appears* (the expected outcome): the larger interface is needed, and the interrupt and DMA questions decide whether to go on.
6. If step 5 answered and room exists: place VF BAR0, set Memory Space Enable, map it in the kernel and read the VF's initialisation segment (firmware version at its start). Then give the VF a command queue page mapped through the PF's mapper and issue one query on the VF's own command interface. *It completes*: the VF's DMA is translated like the PF's. *It times out with an IOMMU fault in the log*: translation is by requester id, and VFs are not usable until macOS maps for them.

## What the hardware test found

On the MacBook (macOS 27.3, build 26C62), ConnectX-5 Ex MCX516A-CDAT, firmware 16.28.2006, in the Thunderbolt enclosure. Everything below is from a build with `REALMLX5_SRIOV` and the `RealMLX5SriovProbeTest` setting; none of it is a feature yet, and nothing has been run on another card, enclosure or Mac.

**The card.** Firmware reports `eswitch_manager` and accepts `ENABLE_HCA` for function 1 from this driver. The stored configuration has SR-IOV on with 64 VFs. The PCI capability is at 0x180; the VF device id is 0x101a; a VF's BAR 0 is 64-bit, prefetchable, 2 MiB.

**Where the VFs are.** Without ARI the first VF is at device 8 of the card's bus, and the enclosure's bridge passes device 0 only. With the card's own *ARI Capable Hierarchy* bit set, the VFs are at functions 2 to 7 of device 0, which the bridge does pass: six VFs, all on the first port. The bridge (8086:0b26) refuses ARI forwarding, so there are no more than six in this enclosure.

**What a VF reads as.** Vendor and device id read all ones, as the specification says; class code 0x020000, subsystem 15b3:0002, PCI Express at 0x60, MSI-X at 0x9c.

**macOS makes no device for it.** The scan reads the vendor id, takes all ones for an empty slot, and builds nothing; asking for a scan changes nothing. Without a device the VF has no DART stream: its first memory request panics the Mac (`DART SID exception`).

**A device can be had.** The scan keeps a function it already has a record for, if the vendor and device it reads equal the ones stored. A record made by hand for 03:00.2, stored with all ones and linked under the bridge the way the family's own add-child does it, is kept by the next scan: the family builds an `IOPCIDevice` for it and the port driver gives it a mapper and a stream id of its own (`_mapRIDToSID ... RID 0x0302 ... SID 3`). Its published vendor and device ids are `ffff`; the rest is right.

**It works through that device.** With its command queue mapped by that device's mapper, the VF left its initializing state and completed `ENABLE_HCA` and `DISABLE_HCA` (status 0, 2 ms), with no DART report.

**The second round: through the family's own records.** (Kits sriov15 to sriov20, 2026-12-29.)

- *Records the family can free.* The record and a range for BAR 0 are allocated from the family's own typed zones, found at fixed distances from the exported `IOPCIDevice::metaClass` in the one IOPCIFamily binary the known builds share and checked at run time by size and name. The size field carries an index of the kernel's in its top byte once the kernel is up, so only the low three bytes are compared.
- *The family places the BAR.* The record is given an unplaced 2 MiB memory range and marked as already sized. The scan then grows the bridge's 32-bit window out of its parent's free space, places the range, and publishes it as the device's memory (`assigned-addresses`, `IODeviceMemory`); the card's VF BAR is written from where the family put it, and VF memory switched on, after the scan. The borrowed window is gone. The VF's first command ran through `mapDeviceMemoryWithIndex(0)`.
- *Several.* Six were made, each completing its first command. The family places a bridge's new children from the end of its list back, and the card has one BAR for all its VFs in order, so the records are linked last first.
- *Removal.* Each record's stored ids are made to disagree with what the function reads and a scan is asked for: the family ends the device and whatever drives it and frees the record and range, in 100 ms, repeatedly, with one, two and six VFs and with a driver running on one. The bridge's window stays at its grown size afterwards; not examined.
- *Owner and ids before matching.* A device-tree entry on the record gives the device its name, `compatible` and `vendor-id`/`device-id` properties ahead of the ones the family works out. A personality with `IONameMatch` on that name is matched (this driver's second personality was). The id registers themselves still read all ones, and `IOPCIMatch` goes by a saved copy of them, so ids cannot be matched on; a hypervisor layer has to take them from the properties, as Linux's vfio-pci fills them in for a VF.
- *The card's switch ports.* `MODIFY_VPORT_STATE` to "follow the wire" was accepted for each VF's port; the first read back admin 2, state 1.
- *This driver on its own VF* (owner name `realmlx5-vf-self`). It starts: firmware start with pages supplied through the PF, an Ethernet interface with a made-up stable address, link active at 100GBASE-CR4, an RDMA device. Four things had to change, each a difference a guest would meet too: the memory-space bit of a VF reads zero and is not waited for; the device can appear before its memory is on, so the first register is waited for; the port's frame size stays the host's, and the VF is held to its vport's; link is the vport's state, whose administrative value reads 2 under "follow".
- *Not working.* The VF passes no traffic: the card's forwarding table is not set up. macOS grants the VF's device no interrupt vectors (MSI-X table of 8; the first `configureInterrupts` fails and later ones answer unsupported), so the driver runs polled on one channel. Apple's DriverKit `AppleEthernetMLX5` still tries a VF nothing else has claimed, and fails.
- *The commands, and this driver on a virtual function* (kits sriov35 to sriov37). `realmlx5 sriov create enN COUNT [self|kext|dext|held ...]`, `remove`, `list`, `mac` and `link` were run on the card: four made with three for this driver and one named for a passthrough kext (which nothing claimed, as meant), one's port set down (its interface went inactive) and back, one's address changed. On one driven by this driver: RDMA passes the byte-verifying test in kernel, direct and BlueFlame modes; TCP at MTU 9000 is 48.7 Gbit/s out and 50.0 in over IPv4, as over IPv6; `realmlx5 recover` resets and restarts it. What that found:
  - *A device is matched before its memory is on.* The family's scan makes the devices and matches drivers before the virtual functions' BAR is written and their memory enabled. A driver that sent its first command the moment the memory answered had it lost: the first to start of four waited out the whole timeout. Each device is now marked `RealMLX5VfMemoryOn` once its memory has been on for 200 ms, and an owner waits for the mark. Four then start at once, repeatedly.
  - *Ten of the pool's 32 vectors are taken by the host's port and the enclosure's bridges*, not eight: with eight held back the last of four was granted one vector of three and passed nothing (why one is not enough is not known; the driver has a path for it). With two physical functions, six virtual functions of three vectors each do not fit behind one Thunderbolt port.
  - *The port is not a virtual function's to change.* Firmware answers its writes of pause, speed, FEC and the port's state with success and changes nothing on the port. The driver refuses them.
  - *A new address is a new interface to macOS.* After `sriov mac` the function's driver must start again to take it (`realmlx5 recover`), and macOS does not name an interface it has not seen before while the console is locked ("Console locked, network interface[new] ignored").
  - *A change of MTU on a virtual function* (kit sriov38) is qualified by its own port in the card's switch alone. The qualification written for the two physical functions reads their PCI capabilities, lane map, host inventory and aggregation state, and a virtual function's firmware offers almost none of those registers (its register masks read empty). Run on the card: 9000 to 1500 and back with traffic at each; at 1500, TCP over IPv6 is 46.9 Gbit/s out and 31.1 in, against 47.2 and 28.8 on the physical function in the same build; RDMA passes its three modes afterwards. A physical function's MTU still cannot be changed while it has virtual functions (its own qualification refuses a function with any enabled): set it first.
- *How many vectors each one asks for* (kit sriov40). With six made, four were granted three vectors and two only one, and with one the Ethernet side does not start: it needs one for commands and events and one for the system's traffic (the third is for RDMA's completions, polled for without it). The physical function now works out what the pool has left for each when it makes them, three when they fit and two when not, and leaves the number on the device. Run on the card: six with two each, every interface answering in about a millisecond, and RDMA passing its three modes on one of them. `sriov create ... vectors=N` asks for another count, and `vectors=0` for none: the function starts, its RDMA device is there, its interface exists and carries nothing (as meant: it is for a process that polls its queues). It still holds one vector of the pool, which the family gives every device before any driver asks.
- *An unplug with virtual functions present* (kit sriov40, 2026-12-29). Three made, two driven by this driver with a ping running over one and one named for a passthrough kext and held by nothing; the Thunderbolt cable was pulled. No panic: every device, driver instance and interface was gone within seconds and the Mac ran on. Once, on one Mac.
- *Apple's DriverKit Mellanox driver still tries a made device nothing else holds*: with one named for a kext and unclaimed, the log shows its start on that device failing. It does not get one that has an owner.
- *Not tried.* Sleep and wake with virtual functions present (the physical function now removes them before it is reset or stops; that code has not run); a dext or another kext as owner; a virtual machine; this driver on a virtual function made by a Linux host.

**The third round: traffic, interrupts, several at once.** (Kits sriov21 to sriov31, 2026-12-29.)

- *One virtual function works end to end.* With the forwarding table below, this driver on its own virtual function passes traffic at the physical function's rate: 48.1 Gbit/s sent and 49.5 received against 48.6 and 49.8 on the port itself (four TCP streams, IPv6, MTU 9000, 5 s, against a Linux host). Made and removed repeatedly.
- *The forwarding table.* Linux's legacy layout was accepted as written: one table (type 4, 64 entries, three groups), an entry for the physical function's address before the table is made the root, one per virtual function, group addresses to every port and the wire, the rest from the wire to the physical function. The physical function's own traffic was unaffected. A flow entry's destinations follow 768 bytes of flow context (832 from the command's start); the encoder first had them 16 bytes early and the card refused the entry.
- *Interrupt vectors are a pool per host port.* Apple's controller gives each port the count in its `#msi-vectors` property, 32 behind a Thunderbolt port, for every function and bridge behind it; a driver keeps what it was granted until it goes. The two physical functions had taken 28 and a virtual function was refused with "no space". The bridges take 8. The SR-IOV build works a physical function's share out from the pool, the number of virtual functions planned and the vectors each asks for (`RealMLX5SriovVfs`, `RealMLX5SriovVfVectors`, `RealMLX5SriovPfVectors`; `realmlx5 set --boot` keeps them in the non-volatile variables and they are read at start).
- *The platform does not write a virtual function's MSI-X table.* The vectors are granted and MSI-X turned on, and every entry is left zero, so nothing fires (a round trip took 20 to 40 ms on the driver's poll). Written by its owner it works: the address is the controller node's `msi-address`, the data the granted vector number less the node's `msi-vector-offset`. This driver does that for a virtual function whose entries are empty. Whoever else owns one on the host has to do the same.
- *Ids and matching.* The family matches drivers by the device's `vendor-id` and `device-id` properties; with the card's ids there, Apple's DriverKit Mellanox driver and this driver's first personality both took made devices. The ids are now `RealMLX5VfVendorId` and `RealMLX5VfDeviceId`, and a made device is matched by its owner name only.
- *A virtual function's command queue register.* Of three made together and untouched, the first read 0x156 and the others 0x80000056, which this driver's test for a queue another driver holds took as busy. A virtual function is now taken whatever it reads, as Linux takes any function.
- *Each device reaches its own function.* A mark written through each of three devices' own mappings read back distinct.
- *Several at once* (kits sriov32 to sriov34). Three virtual functions, each driven by this driver, come up with no help, each with its interface, its three interrupt vectors and about a millisecond a round trip, and carry traffic together: 48.5 Gbit/s sent and 49.7 received in all (two TCP streams each, IPv6, MTU 9000, 6 s), which is the one port's rate through the tunnel shared evenly. Made, checked and removed three times in one boot, with frames arriving during the removals. What that took:
  - *Their drivers start in turn.* Started together, the first one's first command (`ENABLE_HCA`) was never answered and the card never asked the physical function for that function's pages; alone it starts. Not understood; the starts are serialised.
  - *MSI-X entries are corrected, not only filled.* The card stays powered through a restart of the Mac and keeps each table, so entries from an earlier boot, for other vectors, were found and had been left.
  - *Page returns are per function.* On removal the card hands each function's pages back in its own request; the driver held one request and a later one replaced it, so only the last function's pages came back and the card refused to enable the first again (`ENABLE_HCA` syndrome 0x5add95) until a restart.
  - *Nothing is forwarded to a function being removed.* Its switch port is set down and the forwarding table removed before its device goes.
- *Panics met, all in this work's paths.* A start that failed after its interrupt sources were made left them on the device, and the next match of the device panicked in `addInterruptStatistics` (fixed: a failed start releases them). A removal asked for twice wrote through a record already handed to the family (fixed). A DART exception for stream 0 at an unmapped address in the 0x80000000 range, once, when a running virtual function was removed and three were made in the same boot; not seen again since traffic is stopped before removal and page returns are per function, and not proven gone.
- *Not tried.* Sleep, wake and unplug with virtual functions present; more than three; a dext as owner. A virtual machine is below.

**What the first round took** (kits sriov5 to sriov12; the borrowed window and this driver's own allocator are no longer used).

- The record's layout is private and belongs to a macOS build. The offsets are read from the arm64e debug information of that build's Kernel Debug Kit (`driver/kext/realmlx5_sriov_nub.hpp`); the public IOPCIFamily source is older and wrong for it, and under memory tagging a wrong offset is a panic. Builds 26C62 and 26C91 ship the same family binary. The test refuses any other build.
- The VF's BAR has nowhere to go in the bridge's prefetchable window, which is exactly the two ports. The test lends the bridge the top of its parent's unused 32-bit window. The family knows nothing of that: its scan writes the bridge's window back closed and clears the VF's bus-master bit, and the test sets both again. A design has to put the range in the family's records.
- The card gives a new function its memory by asking the PF for pages, and the VF's first command waits for that. The PF's events must be served while a VF starts.
- Apple's DriverKit `AppleEthernetMLX5` matches the made device (it opens it, closes it and turns its bus mastering off). Whatever is to own a VF has to match ahead of it.
- The record is from this driver's allocator and the family would free it with its own; the test leaves it in place until a restart. Unplugging or sleeping with a VF device present has not been tried.
- Not looked at: interrupts for the VF, more than one VF, the eswitch entries that let a VF send and receive, the device's published ids, and handing the device to a virtual machine.

On 2026-12-29 two more things were run on the card and worked. The address check
(`realmlx5 sriov spoofcheck`): with it on, a frame the guest sent from another address did not
arrive and frames from the function's own address did; with it off, the forged frame arrived.
And removal: virtual functions held by the passthrough kext were removed with the guest shut down,
and others made in their place, without a restart.

The same day two guests ran at once, each on its own virtual function of the first port: 42.9
Gbit/s from each alone to a peer on the wire (four TCP streams), about 24.5 from each when both
sent together and about 25 into each when both received, and 30.6 from one guest to the other.
Both functions' interrupts fired and none was dropped.

## In a virtual machine

A virtual function handed to a macOS guest is driven there by this same driver,
and it is the one arrangement run so far. The parts are not all this repository's: the kext that
holds the function on the host and the guest's IOMMU kext (class `VFIOGuestIommu`) belong to the
vfio project, and the guest ran in a build of UTM made for it. What is said here was seen on the
lab's card on 2026-12-30 with those parts as they were that day.

**What the driver does differently in a guest**, all of it chosen by what it finds and none by a
switch:

- *The IOMMU is someone else's.* The function waits for the guest's IOMMU kext to say the machine's
  mapping is ready, and maps through it. The driver holds no code for that IOMMU; another device in
  the same guest uses the same kext.
- *Memory is asked for in one piece first.* Each run of physical memory is one entry in a request
  to the machine's IOMMU, and a request has a limit (1,000 runs in the guest's kext; 1,024 in the
  host's kext from its version 0.28, 256 before). A packet pool that cannot be had in one piece is
  built from pieces of 2 MiB, or smaller if those cannot be had, joined into one buffer
  (`RealMLX5BuffersPieced`, `RealMLX5BufferPieceBytes`). A process's registered memory is mapped
  in sections of 8 MiB for the same reason, and a section the machine's IOMMU will not map is
  tried again at half the size, down to 256 KiB (`RealMLX5MapPieceHalved`,
  `RealMLX5MapPieceLeast`).
- *No function-level reset.* A reset the guest starts stops the machine's device service, so the
  driver's recovery does not use it there.
- *Interrupts are MSI, and one.* Every queue's interrupt arrives on one source. At the rate the
  enclosure allows this was not the limit.

**What was seen.** Ethernet with eight queues at MTU 9000; 49 Gbit/s sent over TCP and 50 received
with eight or sixteen streams (with four the result depends on which queues the streams land on,
25 to 44). RDMA to a peer on the wire, byte-verified: write, read and send at 64 KiB and 1 MiB,
both initiators, 46 to 51 Gbit/s. A guest with 4 GB starts with its pools in pieces and carries
traffic; with 8 GB the pools come whole. A restart of the guest with the function attached comes
back with the same mappings, not twice as many. Shut down, the function is released and can be
removed or given to another guest.

**Limits.**

- On a host kext that takes 256 runs a request (before its 0.28) an 8 MiB section is 512 runs and
  is refused. Before the halving above a registration of more than a few MiB failed there
  (`reg_mr` returns an error); with it a 480 MiB region registers in 4 MiB sections and RDMA runs
  at the same rates (seen on 2026-12-30 with the host kext at 0.27). On 0.28 the sections go
  through at 8 MiB and nothing is halved.
- The firmware's pages for a function stay with the card when the function's driver goes without
  tearing it down: a guest that is killed, and also a macOS guest that is shut down, since macOS
  does not stop drivers at power-off. Each function held 8,426 pages that way. They come back when
  the function is reset (the host kext resets a virtual function at every claim and release from
  its 0.31, seen on 2026-12-31) and when the virtual functions are removed (`sriov remove`, seen
  the same night with one left stranded on purpose: all pages back in six seconds).
- A virtual function that the host's passthrough kext resets before its interrupts were first
  set up on the host delivers one interrupt and then none to a guest that uses MSI-X, until
  the functions are made again (seen on 2026-12-31 with a Linux guest; a macOS guest uses MSI
  and showed nothing). The card is not the cause: read from the host, the function's MSI-X
  table then held the same message in both entries, with nothing masked and nothing pending,
  where a working function holds two different ones. The state is in the device macOS made
  for the function. The passthrough kext avoids it by resetting a function only when its
  user goes (its version 0.32 on with that setting, the default from 0.34).
- Six virtual functions leave each two interrupt vectors, not three: the port's pool of 32 is
  shared (see above). Two carry Ethernet with one queue's interrupt. At MTU 9000 that was not
  the limit.
- When Ethernet cannot start, the reason is in `RealMLX5EthernetRefusal` and the
  `RealMLX5EthIpStart…` properties, and the interface reports its link down
  (`RealMLX5SystemEthernetLinkHeld`) until it is turned off and on. The link report is in the
  code and has not been run on the card; before it the interface showed an active link and
  carried nothing.
- A guest boot that builds newly approved kernel extensions into its collection must be made
  without the function attached: with it attached the machine stopped each of three times and the
  approval was lost. Install, approve, restart without the function, then attach it.
- Not run: two functions in one guest, IPv6 and MTU 1500 in a macOS guest, sleep of the host with
  a guest running, a function taken from a guest while it carries traffic.

**A Linux guest.** Not this driver: Linux's own `mlx5_core` and `mlx5_ib` on the virtual function,
in a QEMU guest (Debian 13, kernel 6.12 with 16 KiB pages) under the vfio project's build of UTM,
on 2026-12-31. This repository's part is the physical function: it gives the function its pages,
its port in the switch and its address, and takes the pages back. What was seen, against the same
peer on the wire, the switch not marking congestion:

- TCP with four processors at MTU 9000: 54.6 Gbit/s received and 50.4 sent with eight streams,
  48.9 and 44.2 with one. With one processor at MTU 9000, 47.8 and 50.4; at MTU 1500, 28.5 and
  47.7. The guest had one queue (two vectors, see above).
- RDMA with `perftest`, 1 MiB messages, one queue pair: 50.8 Gbit/s written and 50.9 read out of
  the guest, 36.2 and 38.5 into it. Into the guest is the figure the physical function has itself
  on an unmarked switch; with the switch marking (and the physical function's interval between
  congestion notifications at 8 us) it was 56.8 both ways into the guest, with no packet out of
  sequence. A virtual function has no congestion settings of its own to set from Linux.
- A guest of 2,046 MiB has all its memory mapped once. A larger one (4 GiB was run) maps on
  demand through a module in the guest, which is the vfio project's; the rates were the same
  within 5%.
- Attached and detached from a running guest four times, the orderly way (the guest unbinds its
  driver first): the physical function's page count went up by 8,426 and came back each time.
- Each register access of the guest's is trapped by QEMU. Latency from a Linux guest was not
  measured.

### Virtual functions made at start

Virtual functions do not outlast a restart, an unplug of the enclosure or a reset of the port: the
card forgets them. The setting `RealMLX5SriovAtStart`, kept in the machine's non-volatile
variables, has the driver make them again each time it starts on the card's first port:

```
sudo realmlx5 set --boot RealMLX5SriovAtStart 6 guest    # the arguments of `sriov create` after the port
sudo realmlx5 set --boot RealMLX5SriovAtStart default    # none at start, as before
realmlx5 set --boot RealMLX5SriovAtStart                 # what is kept
```

It is how many (one to six) and then who each is for, the last one given standing for the rest and
`host` where none is given, exactly as `realmlx5 sriov create enN` takes them: `host`, this Mac,
as another interface of this driver; `guest`, a virtual machine, through the passthrough driver;
`reserved`, nobody. So `6 guest` is six for guests, and `4 host host guest` is two for this Mac
and two for guests. The words of the first builds (`self`, `kext`, `held`, and `dext` for a guest
served by a driver extension) are still taken, and the notes below use them where they record
what was run. The
driver makes them about half a second after the port has started, by the command's own path, so
what is refused there is refused here and `RealMLX5SriovStatus` says why;
`RealMLX5SriovAtStartResult` says `made` or `refused`. A text that is not such arguments makes
none (`RealMLX5SriovAtStart` then reads "not understood: none made"), and the port starts either
way. Their addresses are the ones they always get, derived from the port's own. Once the system is
up root changes them with `sriov remove` and `sriov create` as before; the setting only decides
what there is after the next start of the driver. It is read on a physical function only, never
by this driver on a virtual function or in a guest. Not set, nothing is made at start.

Run on the lab's card (2026-12-31, `6 guest`): after a restart of the Mac the six were there with
no command given, with their usual addresses, each claimed by the passthrough driver, and the
physical function at its idle page count. Changed by hand afterwards: the six removed, three made,
those removed and six made again, each step as the command reports it and the page count back at
idle after each removal; the setting was left as it was. Not run yet: a mix of owners, a text that
is not understood, an unplug and replug of the enclosure, and a port recovery with the setting in
place.

### A function taken from a running macOS guest and given back

The passthrough kext can take a function out of a running guest and put it back (its module in
the guest terminates the driver, the way an unplug does, and publishes the function again
afterwards). What this driver needed for that, found on 2026-12-31 with the lab's card, a macOS
27.3.1 guest and four TCP streams running into it:

- A device can be terminated while the driver is still starting on it; the teardown then ran on
  another thread and deleted the state `start()` was using, and the guest panicked in `start()`.
  The teardown now waits for a start in progress, whichever way it is asked for.
- The kext stays loaded once it has started. Left without a device for about a minute, macOS
  unloaded it and then `IORDMAFamily`, and Apple's family panicked in its own thread when both
  were started again at the return of the function. With the kext resident the function was away
  for 5 min 19 s and came back into the same boot.
- After the return: interrupts arrive (ping 0.74 ms; they did not with a passthrough kext that
  let the guest's reset of the function through to the card, where it cleared what the host had
  armed), TCP was 55.0 Gbit/s in and 54.6 out, and a byte-verified RDMA run of 16 MiB messages
  gave the figures of a first start (50.4 written, 38.6 read, 36.4 and 50.5 from the peer).
- The address set by hand on the interface does not come back with it; a service configured in
  System Settings does.

With a process in the guest using RDMA: see Known bugs.

## Known bugs

**A function taken from a macOS guest while a process there uses RDMA** (2026-12-31). Apple's
`IORDMAFamily` ends a process's objects as soon as the termination of the device reaches its user
client, in the first pass and before any `willTerminate`, without waiting for a call that process
has in flight. Seen three ways in a guest with a 1 MiB write running, each a guest panic: a second
driver started on the function by this driver's own recovery while the first was still going (a
fault in `start()`); a poll that came back to a completion queue the family had freed (a null
pointer in `ib_uverbs_poll_cq`); and, with polls refused first, the process's cleanup calls
meeting the family's close (the kernel stopping on the family's lock). What the driver does now:
a terminated driver does not recover; every teardown waits for a start in progress; and when the
driver hears of its termination it refuses posts, polls and arms and waits, for at most a second,
until no process has the device open, before the family hears. With that, four removals in one
guest boot passed (the guest writing and the peer writing, away for 30 s and for 120 s), with
interrupts, TCP and a byte-verified RDMA run right afterwards. What is left: a process that keeps
the device open and keeps calling after errors can still meet the family's close, and one that
holds the device idle costs the second. Only kernel polling was run; not the direct modes.

**Processes that hold the RDMA device through a removal** (2026-12-31, left for later). What the
entry above leaves open, in a guest or at an unplug of the host's own card:

- A process that keeps the device open and still makes calls after they have begun to fail (a
  daemon that polls in a loop and retries, a job that retries sends) can meet the family's close
  once the driver's one second is over, and that is a kernel panic. Not tried; the window is
  known from the three faults above.
- A process that holds the device open and idle (a daemon waiting for a connection, the
  responder of the bandwidth tool) is safe, but every removal waits the full second for it, and
  it is left with a handle to a device that is gone until it is restarted.
- The driver does not send the device-fatal event (`IB_EVENT_DEVICE_FATAL`) at a removal. Sending
  it would let software that listens for it close in time.
- Only kernel polling was run under a removal, not the direct or BlueFlame modes.

**A rate limit stops the function's sending.** `realmlx5 sriov rate` is accepted, the card says its
switch has a scheduler with a ceiling and a share, and the elements read back as written. With one
set, the function sends about a megabyte and then nothing: its packets are posted and never
completed, and the host's count of it stops. Taking the limit off restores it. It is the same at
every rate tried (1000 to 90000 Mbit/s), with a share and no ceiling, at MTU 1500 and 9000, to a
peer on the wire and to the host's port, with the limit set before the guest started, with an
element for the physical function beside it, with a ceiling on the arbiter, and with the port's
traffic classes set as Linux sets them. The physical function stalls the same way when it is given
a ceiling, so this is not about virtual functions or the guest: it is something in how this driver
sets up the card or its send queues. The units are Linux's (Mbit/s in `max_average_bw`). Do not
use `sriov rate` until this is found. Next to try: QUERY_SQ on a stalled queue, to see whether the
card has read the send doorbell record.

**A VLAN on a function does not reach a tagged peer.** `realmlx5 sriov vlan` is accepted and the
function is cut off from untagged peers, as it should be, but it did not reach a VLAN interface
made on the host's own port with the same id. Which side drops the frames is not known: the
switch's insert and strip for the function, the two filters, or the host port's own handling of
tagged frames. Not tried against a tagged peer on the wire.

### Seen once, not seen again

**A second guest whose function got no interrupts.** The first time two guests were run, the
second (a copy of the first, on its first start, on the second function, straight after the two
functions were made) had its interface up and the card delivering frames to its function, but the
host saw none of that function's interrupts and the guest sent nothing. Four later starts did not
show it: that function alone, the copy started first, the original started first, and the same
order again after the functions were removed and made anew. What was different the once: it was
the copy's first start, when the guest met its interface for the first time.
