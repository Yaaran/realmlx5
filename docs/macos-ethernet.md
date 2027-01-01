# ConnectX ports as macOS network services

Each supported ConnectX port appears as an ordinary Ethernet interface
(`enN`) that also carries RDMA (`rdma_enN`). macOS brings it up, assigns its
addresses and shows it in **System Settings → Network**. This is what
`python3 tools/build.py native` builds. Nothing has to run at startup, and no
MAC address or personality key selects a port. Keep a separate management
interface available for setup.

When macOS enables the interface, the driver starts eight receive queues,
eight send queues, eight receive workers, parallel buffer preparation, IPv6
steering, checksum and TCP segmentation offload and guarded software LRO.
Applications still control their own socket buffers.

## Set up a port

Find the port's hardware address in `networksetup -listallhardwareports` and
use its `enN` name. The number can change if cards are added or moved.
In **System Settings → Network**, keep one enabled service on the port and use
**Details → TCP/IP** to choose its addresses. On an isolated subnet without
DHCP, set an IPv4 address and mask manually and leave the router blank. Leave
IPv6 enabled; link-local only is enough. Each port has its own service, queues
and MTU, but both share the Thunderbolt tunnel's throughput.

**Link speed and duplex.** Media selection is Automatic unless changed. Check
`networksetup -getmedia "$IFACE"` with the verified interface name.
`Current` is the selection; `Active` is the negotiated mode. For example,
a 100GBase-CR4 connection runs at full duplex. Flow control is reported
only when global pause is active in both directions. On a direct-attach
cable the driver also offers each speed the port can run (100, 50, 40, 25
and 10 Gbit/s on the lab card). Selecting one offers the peer that speed
alone and takes the link down and up; the peer has to offer it too, or the
link stays down until Automatic is selected again. The selection lasts until
the driver next starts. On other cables only Automatic and the mode running
are offered, and selecting the latter changes nothing. Checked on hardware
2026-12-24: 40 Gbit/s selected (the port offered that alone; the lab switch
did not link at it), 100 Gbit/s selected and linked, Automatic restored.
Error correction, pause per priority and the rest are in `tools/realmlx5.c`.

**VLAN interfaces.** The ports are VLAN parents: create one in System
Settings or with `networksetup -createVLAN NAME enN TAG`. The card takes the
tag off arriving frames and the driver passes it on beside the packet; macOS
puts the tag on what it sends, and checksum and segmentation offload still
apply. A VLAN interface's MTU may be as large as the port's. Arriving VLAN
traffic is not merged into large packets, so receiving over a VLAN costs more
per byte than receiving untagged. Checked on hardware 2026-12-24 against a
Linux VLAN interface: ping both ways, full-size frames at an MTU of 9000, and
4 GB of TCP each way with equal checksums.

**Changing the MTU.** In **Details → Hardware**, Automatic defaults to
9000 bytes, bounded by the device's frame limit. To change it while
connected, pause transfers and close RDMA queue pairs. Keep the service
enabled. Choose Manual and a custom MTU, or use `networksetup` with the
verified interface name in `IFACE`. For example, to set 4096:

```sh
networksetup -listvalidMTUrange "$IFACE"
networksetup -setMTU "$IFACE" 4096
```

The minimum is 1280. A saved preference can precede the live change.
Wait for `networksetup -getMTU "$IFACE"` and `ifconfig "$IFACE"` to agree
with the requested value and for the link to be active. On a successful
resize the selected port reports `RealMLX5MtuState=committed`, a new
`RealMLX5MtuGeneration` and `RealMLX5EthernetMTU` equal to the requested MTU.
The hardware administrative and vport frame sizes include 22 extra bytes.
Frames the system sends while the change is in progress are kept, in order
and up to 8,192, and sent when it finishes (`RealMLX5EthTxHeld`,
`RealMLX5EthTxHeldSent`). Going to a smaller MTU, a kept frame built for the
old one may no longer fit and is refused. Checked on a ConnectX-7 in a
virtual machine on 2026-12-28: 40 changes under TCP load in both directions,
every kept frame sent and no connection left crawling, where 6 of 80 changes
had left one before. Not yet run on the ConnectX-5.
Check the GID and active RoCE MTU before reconnecting. If the values
disagree, keep transfers paused and inspect the driver's refusal and
`RealMLX5MtuScope` diagnostics.

To remove the override and restore automatic media selection, use
`networksetup -setMTUAndMediaAutomatically "$IFACE"` and check the live
values again.

The **RoCE path MTU** is a separate payload limit. The provider reserves
96 bytes for headers. Ethernet MTUs of 1280–2143 allow 1024-byte RoCE
payloads; 2144–4191 allow 2048; 4192 and above allow 4096. Select an RDMA
path MTU supported at both ends. For example, use 1024 on a 1500-byte link.
At Ethernet MTU 4096 the provider advertises 2048, but
`validation/runners/native_cross_host.py` accepts only 1024 or 4096. Use `--path-mtu 1024`
there; a 4096-byte operation can span multiple packets.

Before it writes, the driver checks whose port the change touches, and
`RealMLX5MtuScope` says which of two checks it made:

- `paired`: another function of the card is also this driver's (the two ports
  of a two-port card). Both functions are held for the change and each must
  show its own port and module, with nothing shared, and that no other host
  shares the card. A card whose firmware offers no multi-host inventory
  register is treated as a single-host card, which is the case for the lab
  ConnectX-5 Ex. A card that offers the register must name this Mac as its
  only host; if it cannot, the change is refused with `pair-refused`.
- `single-function`: this driver holds one function and no other of the same
  card: a one-port card, a function given to a virtual machine while the other
  stays with its host, or a second function that another driver holds (that
  one is waited for, for a second, before it is taken as not ours). The
  function is held and examined alone. The write names the function's own port
  (`local_port` 1 of the port MTU register, and the function's own vport), as
  the Linux driver does it without asking the other function, so what needed
  the second function is not required: its presence and pin, function numbers
  0 and 1, a card of exactly two functions, bus and device numbers in firmware
  equal to the system's (a hypervisor renumbers them), and ports, modules,
  addresses and host identity compared across the two. What the function says
  about itself is still required, including the host inventory; a refusal
  there reads `single-refused`. `driver/kext/managed_scope_single.hpp` has the
  list.

A change that cannot start, or stops at a check, leaves the reason in
`RealMLX5MtuScope` and returns "Resource busy" or "Operation not supported":
`sibling-not-ready` or `owner-busy` (the other function is still starting or
is in a change of its own), `sibling-not-ours-yet`, `function-not-ready`,
`pci-identity-refused` or `pcie-capability-refused` (not an Ethernet PCIe
endpoint as the driver knows one), `pci-refused` (extended capability list,
with `RealMLX5MtuScopePciOffset` and `RealMLX5MtuScopePciWord`),
`query-refused` (a firmware read, with `RealMLX5MtuScopeCommand`, `Register`,
`Syndrome` and `Error`, and what was read in `RealMLX5MtuScopePF0Detail` or
`PF1Detail`), `pair-refused`, `single-refused`, `interface-binding-stale`,
`owner-lost`, and for a registry that is not as expected or changed under the
check `no-pci-bridge`, `no-bridge-parent`, `bus-survey-failed`,
`bridge-changed`, `function-attachment-changed`, `function-identity-stale`,
`pci-changed`, `interface-closing`. A function held alone may also be an
endpoint integrated in the root complex (PCIe device type 9), which is how a
hypervisor can present a passed-through card on its root bus; a pair must be
ordinary endpoints. `checking` is shown only while the check runs. No per-card build
is needed.

The single-function check has been run on simulated evidence only
(`test-scope-single`), not on a card.

On the lab Mac (generic build, 2026-12-22) each port was changed from 9000 to
1500 and back while the other carried traffic, and byte-verified RDMA passed on
both ports afterwards.

**Lab limits.** Disabling and re-enabling a service during queue setup or
traffic can race with queue shutdown. Stop applications before changing
configuration and keep the Mac awake for a run. Do not cycle the enclosure or
unload the live driver.

## RDMA addresses

The driver keeps one RoCE v2 GID for each address macOS has on the port:
IPv4 addresses as `::ffff:a.b.c.d`, and the IPv6 link-local address that macOS
chose. Entry 0 is always the link-local address derived from the hardware
MAC. macOS does not normally assign that address, so other hosts cannot find
the port by it. Use one of the other entries.

```sh
build/cx5-native-check --provider /usr/local/lib/rdma/librealmlx5-rdmav34.so --require-gid
```

This lists each live entry. Entry numbers can change when addresses change, so
select by address and look the number up when connecting.
`validation/runners/native_cross_host.py`, `validation/bandwidth/run_bw.py` and `mcdma2 test` do this
themselves; `build/native-verbs-peer` accepts an address in place of a number.
Programs that take a GID index, including mcdma2's `mcdma2-rpcd` and `realmlx5-bw`, need the
current number. Existing connections survive an address change; new ones need
the new table. Use `--ndp-state auto`, which relies on ordinary IPv6 neighbor
discovery.

## Verify

Check `kmutil showloaded` for the expected UUID, then the port's live values:

```sh
ifconfig "$IFACE"
build/realmlx5 set --interface "$IFACE"
```

`RealMLX5SystemEthernetState=ready`, `RealMLX5EthernetStage=ip`,
`RealMLX5EthernetProfileActive=performance` and `RealMLX5EthernetRefusal=none`
describe a working port. A link light alone does not show that it can send and
receive. During RDMA activity a busy device command can delay a sample, so
check a surprising value again while idle. Then run the
[hardware checks](hardware-validation.md), including byte-verified RDMA in
each posting mode.

**Interface counters.** For `enN`, compare `netstat -ibn -I "$IF"` with
the driver over the same interval. Count a received LRO aggregate as one
delivered packet and a confirmed segmentation-offload request as one sent
packet. The driver adds receive credit including Ethernet headers only when
macOS leaves both counters unchanged during delivery on a Skywalk-capable
port. If the stack accounts for the list, its byte count can exclude the
headers. A failed sample or an accounting change during delivery can leave
a batch uncredited. Keep the service enabled during measurements.
macOS counts transmit bytes before driver padding. Compare queue and peer
statistics for physical frames and use verified payload bytes for goodput.

**The `mcdma2` command** (in the mcdma2 repository, which is historical and not in use). `mcdma2 configure` leaves Ethernet addresses and
neighbors to macOS. `mcdma2 test`, `detect` and `bandwidth` use on-demand IPv6 discovery
for Ethernet links and require Python 3 and this repository's `validation/runners/`
directory. Select the destination with `mcdma2 map MAC_ID:INTERFACE PEER_ID/INTERFACE`
before testing a switched Ethernet link. Neither carrier nor a cached neighbor
selects a peer. `detect` checks the selected Ethernet pair; it does not try
other reachable peers on that port. The bandwidth runner compares each new
descriptor against both selected MAC addresses and GIDs. A different endpoint
using an old interface name must be selected again. The CLI records both
hardware addresses for new Ethernet mappings. When configuring static
links elsewhere, it refuses to replay a stale Ethernet reciprocal from
`/etc/realmlx5/neighbours.conf`. Verify the ownership of those saved rows
before retrying. A separately maintained, matching permanent neighbor in
the kernel cache can still be used by `--ndp-state auto`.

## Receive threads and the macOS firewall

Each of a port's eight receive queues passes its packets to macOS on its own
thread. The registry property `RealMLX5EthSyncInput` reads `on` when this is
active, `unavailable` when the running macOS build did not offer it, and `off`
when it was disabled. On a build other than `26C91` it is `unavailable` and the
port uses the single macOS input thread, as before.

Known bug: with the macOS application firewall enabled (System Settings →
Network → Firewall), UDP receive over several flows collapses in this mode. On
the lab Studio, eight flows of 8972-byte datagrams sent at 20 Gbit/s arrived at
2.6 to 7.3 Gbit/s with the firewall on and at 20.0 Gbit/s with it off; one or
two flows were not affected, and TCP and RDMA were not affected. The cause
inside the firewall has not been identified.

These ports are normally back-end links with the firewall off. For a port that
needs the firewall and multi-flow UDP, keep the single input thread:

```sh
sudo nvram boot-args="realmlx5_sync_input=0"   # then restart; replaces any existing boot-args
```

With the firewall off, the same eight-flow test received 38.6 to 44.8 Gbit/s
of 45 Gbit/s sent; a run of the earlier driver with the firewall on received
25.9 to 27.3. The single input thread has not been measured with the firewall
off, so part of that difference may be the firewall alone.

## A bond over the card's two ports

Not yet tried on hardware; [link-aggregation.md](link-aggregation.md) has the
design and what is unverified.

A bond (System Settings → Network → ⋯ → Manage Virtual Interfaces → New Link
Aggregate) gives its members one hardware address, the first member's. The
driver accepts an address from the system and gives the card's own back when
the member leaves the bond. The RoCE address derived from the hardware address
follows it.

The address change is refused while an RDMA queue pair exists on the port or a
process holds a command channel on it (a DPDK application, for example). Stop
those on both ports before making or removing a bond. A member whose address
change was refused is taken into the bond by promiscuous receive instead.

`ioreg -r -c RealMLX5CX5Native -l` shows, per port, `RealMLX5AddressOwn` (No
while the port uses an address the system gave it), `RealMLX5AddressChanges`,
`RealMLX5AddressRefusal`, `RealMLX5AddressListed` and `RealMLX5Promiscuous`.

The card's own firmware aggregation is separate and off unless the driver was
installed with `RealMLX5LinkAggregation` set; `RealMLX5LagState` shows it.

## Upgrade from the startup helper

Earlier lab builds installed a one-shot job, `org.realmlx5.performance`. It is no
longer needed and refuses any driver other than the one it was packaged for.
Remove it with the `tools/install-performance.sh --disable PACKAGE_SHA256`
command from the checkout that installed it, before installing a newer driver.
That moves its files to a backup folder and changes nothing in the driver or
Network settings. The former `RealMLX5SystemEthernetMAC` personality key is
ignored.

