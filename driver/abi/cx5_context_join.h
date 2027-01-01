/* SPDX-License-Identifier: Apache-2.0 */
/* A verbs context joined to a command channel.
 *
 * A process that builds firmware commands itself (driver/abi/realmlx5_devx.h)
 * has a firmware identity of its own, and firmware lets its commands name
 * only objects made under that identity. A verbs context opened with this
 * record in the driver's part of the request makes its protection domains,
 * completion queues, queue pairs, shared receive queues and DC targets under
 * the identity of the named connection, which must be one this process
 * opened. This is what a context opened with MLX5DV_CONTEXT_FLAGS_DEVX is on
 * Linux. Memory keys stay the kernel's, as there.
 *
 * In such a context: no XRC, and a completion queue cannot have a
 * completion channel (its events would arrive on the kernel's event queue,
 * which such a queue may not name). */
#ifndef REALMLX5_CX5_CONTEXT_JOIN_H
#define REALMLX5_CX5_CONTEXT_JOIN_H
#include <stdint.h>
#define REALMLX5_JOIN_MAGIC 0x314e4a52u /* "RJN1" */
struct realmlx5_context_join {
    uint32_t magic, reserved;
    uint64_t name;
}; /* name: realmlx5_devx_share */
/* In the answer to alloc_pd of a joined context: the domain's number. */
#define REALMLX5_PD_MAGIC 0x31445052u /* "RPD1" */
struct realmlx5_pd_reply {
    uint32_t magic, number;
};
#endif
