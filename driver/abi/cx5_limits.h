/* SPDX-License-Identifier: Apache-2.0 */
#pragma once

/* Object bounds the kernel enforces and the userspace provider mirrors in
 * its own tables. They are not part of any shared memory layout: a kernel
 * and a provider built with different values still work together, and the
 * smaller bound applies. Each kind is counted on its own. The device values
 * are powers of two because they size the fixed lookup tables. */
#define REALMLX5_DEVICE_CONTEXTS 256u   /* open contexts (processes) per device */
#define REALMLX5_CONTEXT_OBJECTS 1024u  /* PDs, CQs or QPs per context */
#define REALMLX5_DEVICE_OBJECTS 4096u   /* PDs, CQs or QPs per device */
#define REALMLX5_CONTEXT_SRQS 64u       /* shared receive queues per context */
#define REALMLX5_DEVICE_SRQS 256u       /* shared receive queues per device */
#define REALMLX5_CONTEXT_WINDOWS 256u   /* memory windows per context */
#define REALMLX5_DEVICE_WINDOWS 1024u   /* memory windows per device */
#define REALMLX5_DEVICE_XRCDS 64u       /* XRC domains per device */
#define REALMLX5_XRC_QUEUES 64u         /* XRC receive queues per context */
#define REALMLX5_CONTEXT_REGIONS 16384u /* memory regions per context */
#define REALMLX5_DEVICE_REGIONS 65536u  /* memory regions per device */
