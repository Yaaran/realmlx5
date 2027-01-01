/* SPDX-License-Identifier: Apache-2.0 */
/* What the driver says about each RDMA queue pair it holds, for `realmlx5 rdma qp`: who made it and what its
 * owner has asked it to move. Left once a second in the port's registry property RealMLX5RdmaQps as an array
 * of these records, with RealMLX5RdmaQpCount for how many there are (the array holds at most
 * REALMLX5_QP_REPORT_MAX of them). */
#ifndef REALMLX5_QP_REPORT_H
#define REALMLX5_QP_REPORT_H
#include <stdint.h>
#define REALMLX5_QP_REPORT_MAX 256u
/* The kinds, as `type` gives them. */
#define REALMLX5_QP_RC 0u
#define REALMLX5_QP_UC 1u
#define REALMLX5_QP_UD 2u
#define REALMLX5_QP_XRC_INITIATOR 3u
#define REALMLX5_QP_XRC_TARGET 4u
#define REALMLX5_QP_DC_INITIATOR 5u
#define REALMLX5_QP_DC_TARGET 6u
struct realmlx5_qp_report {
    uint32_t qpn, remote_qpn;
    /* The process that made it, 0 for the kernel, and the start of its name. */
    int32_t pid;
    /* state: 0 reset, 1 init, 2 ready to receive, 3 ready to send, 4 to 6 draining or failed, as verbs number
     * them. direct: its owner posts its own requests, and keeps the counts below itself. */
    uint8_t type, state, direct, reserved;
    char name[16];
    /* What its owner asked it to move: bytes of sends and writes, bytes of reads, and how many requests. What a
     * peer writes into or reads from its owner's memory is not here: nothing on this side is asked for it. */
    uint64_t out_bytes, in_bytes, requests;
};
/* Where a queue pair's owner keeps those three counts when it posts its own requests: this far into the page
 * of the queue pair's doorbell record, which the card reads only the first eight bytes of. */
#define REALMLX5_QP_COUNTS_OFFSET 64u
struct realmlx5_qp_counts {
    uint64_t out_bytes, in_bytes, requests;
};
/* What each holder of the port's RDMA device has made, for `realmlx5 rdma procs`: one record for each verbs
 * context a process has open, one for each command channel (`channel`), and one for the kernel when it holds
 * anything itself (pid 0). Left once a second in RealMLX5RdmaHolders, with RealMLX5RdmaHolderCount. */
#define REALMLX5_HOLDER_REPORT_MAX 96u
struct realmlx5_holder_report {
    int32_t pid;
    uint8_t channel, reserved[3];
    char name[16];
    uint32_t pds, cqs, qps, srqs, mrs, reserved2;
    /* registered_bytes: the lengths its memory registrations were made with. pinned_bytes: what those keep
     * wired, in whole 16 KiB pages, a range registered twice counted once. Both 0 for a command channel,
     * whose registrations are only counted (mrs). */
    uint64_t registered_bytes, pinned_bytes;
};
#endif
