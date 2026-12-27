# realmlx5-devx

A small C library that gives DPDK's mlx5 code a "DevX" library on macOS: the calls its Windows path gets
from Mellanox's `mlx5devx`, implemented over the command channel (root and administrator accounts) of the
realmlx5 kernel extension (a ConnectX-5 Ex in a Thunderbolt enclosure on an Apple Silicon Mac).

It is one piece of a DPDK port to macOS. The other pieces are the kernel extension, which owns the device,
and DPDK's own macOS platform layer and mlx5 `darwin` directories, which are separate work.

## What it supplies

`include/realmlx5_devx_shim.h` is the whole interface:

- Ports: list them (no privilege), open one (root or an administrator account; root only with a driver before bf547f2), read its address, MTU, speed and link state.
- Firmware commands and objects, with the driver's handle kept beside each object.
- Registration of the process's memory, in 16 KiB pages where the memory allows and 4 KiB otherwise.
- A mapped doorbell page and the event queue number.
- Receive rules that match on the outer headers and deliver to a receive interface.
- MTU, the device clock and its rate.
- The port's IEEE 802.3 counters: frames and bytes on the wire for everyone using the port, errors and pause frames.
- Pause frames on or off for the port, and send rates (packet pacing) for send queues.
- Rules that drop, mark or count what they match, and the port's count of frames it had no room for.
- A file descriptor that becomes readable on completion, link and removal events.
- Event channels: a descriptor of its own for the completion queues subscribed to it, each with a cookie, so
  one thread can sleep on one queue.

## Whole port or shared port

By default the first receive rule takes the whole port: every frame the port receives goes to the
process's rules and macOS receives nothing on that interface until the last rule is removed or the port is
closed. `rmx_set_port_mode(ctx, RMX_PORT_SHARED)`, or `REALMLX5_DEVX_SHARED=1` in the environment, keeps
macOS's traffic with macOS; rules then see frames to a destination address macOS does not use (the rule
must match every bit of it), or whatever no other rule takes.

`rmx_set_port_mode(ctx, RMX_PORT_AHEAD)`, or `REALMLX5_DEVX_AHEAD=1`, is how Linux shares a port: every
frame the port receives meets the process's rules first, whoever it is addressed to, and what none of them
takes goes to macOS as before. A rule can so take one flow out of the traffic to the port's own address.
It needs a driver from commit e7dde12 on; a rule fails with `ENOTSUP` where the device cannot do it.

## Build and test

From the repository root, with the rest of realmlx5:

    cmake -B build -G Ninja
    cmake --build build                  # build/librealmlx5devx.a and build/shim-check
    cmake --build build --target check   # the offline suites, this library's among them: a fake channel, no hardware, no privilege

`build/shim-check` lists the ports. `sudo build/shim-check en15` exercises every call on real hardware and
then receives and sends a frame through the shim alone; something must be sending to the port (a ping to its
peer is enough), and macOS receives nothing on that port for the few seconds the check holds it.

## Limits

- Root or an administrator account, as the channel is. Setting the MTU still needs root.
- Rules match outer L2 to L4 headers only, with no priorities; where two match, the one matching more bits
  wins. Sixteen distinct masks per port, 256 rules per connection.
- No shared receive queue pools and no queue counters on this device and firmware.
- A command sent with `rmx_cmd` must not create an object; use `rmx_obj_create`.
- macOS only (IOKit).

## Licence

BSD-3-Clause; the channel header it uses, `driver/abi/realmlx5_devx.h`, is the driver's and Apache-2.0. See `NOTICE` in this directory and `PROVENANCE.md` at the top.
