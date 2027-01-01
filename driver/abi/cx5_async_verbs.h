/* SPDX-License-Identifier: Apache-2.0 */
/* Async event declarations that Apple's <infiniband/verbs.h> leaves out.
 * Apple's librdma exports ibv_get_async_event and ibv_ack_async_event and its
 * kernel core queues the events; only the header is silent. The layout and
 * the numbers are rdma-core's, which Apple's library follows. Include after
 * <infiniband/verbs.h>. */
#pragma once
#include <stdint.h>
struct ibv_modify_cq_attr; /* named by Apple's header and defined in apple_verbs_more.h */
#include <infiniband/verbs.h>

enum ibv_event_type {
    IBV_EVENT_CQ_ERR,
    IBV_EVENT_QP_FATAL,
    IBV_EVENT_QP_REQ_ERR,
    IBV_EVENT_QP_ACCESS_ERR,
    IBV_EVENT_COMM_EST,
    IBV_EVENT_SQ_DRAINED,
    IBV_EVENT_PATH_MIG,
    IBV_EVENT_PATH_MIG_ERR,
    IBV_EVENT_DEVICE_FATAL,
    IBV_EVENT_PORT_ACTIVE,
    IBV_EVENT_PORT_ERR,
    IBV_EVENT_LID_CHANGE,
    IBV_EVENT_PKEY_CHANGE,
    IBV_EVENT_SM_CHANGE,
    IBV_EVENT_SRQ_ERR,
    IBV_EVENT_SRQ_LIMIT_REACHED,
    IBV_EVENT_QP_LAST_WQE_REACHED,
    IBV_EVENT_CLIENT_REREGISTER,
    IBV_EVENT_GID_CHANGE,
};
struct ibv_srq;
struct ibv_async_event {
    union {
        struct ibv_cq *cq;
        struct ibv_qp *qp;
        struct ibv_srq *srq;
        void *wq;
        int port_num;
    } element;
    enum ibv_event_type event_type;
};
/* Apple's library exports ibv_get_async_event, but in macOS build 26C91 it
 * reads the event with POSIX read() on a handle that is not a file
 * descriptor, so it always fails. These two do what it was meant to do, with
 * the library's own calls.
 *
 * realmlx5_async_open gives the context its event file if it has none. An
 * object reports to the file its context had when the object was created, so
 * call it right after ibv_open_device. The realmlx5 provider does it itself
 * when it opens a context; then this does nothing.
 *
 * realmlx5_get_async_event blocks until the device has an event for this
 * context; 0 on success, -1 otherwise. The call cannot be watched with
 * poll or kqueue. Every event read must be acknowledged with
 * ibv_ack_async_event: destroying the object it names waits for that. */
int ibv_cmd_alloc_async_fd(struct ibv_context *);
long darwin_file_read(int, int, void *, int);
void ibv_ack_async_event(struct ibv_async_event *);
static inline int realmlx5_async_open(struct ibv_context *context) {
    return context->async_fd != -1 ? 0 : ibv_cmd_alloc_async_fd(context);
}
static inline int realmlx5_get_async_event(struct ibv_context *context, struct ibv_async_event *event) {
    /* The kernel's record: the object's user handle (or the port), then the event. */
    struct {
        uint64_t element;
        uint32_t type, reserved;
    } record = {0, 0, 0};
    if (context->async_fd == -1 ||
        darwin_file_read(context->cmd_fd, context->async_fd, &record, (int)sizeof(record)) != (long)sizeof(record))
        return -1;
    event->event_type = (enum ibv_event_type)record.type;
    switch (record.type) {
    case IBV_EVENT_CQ_ERR: event->element.cq = (struct ibv_cq *)(uintptr_t)record.element; break;
    case IBV_EVENT_QP_FATAL:
    case IBV_EVENT_QP_REQ_ERR:
    case IBV_EVENT_QP_ACCESS_ERR:
    case IBV_EVENT_COMM_EST:
    case IBV_EVENT_SQ_DRAINED:
    case IBV_EVENT_PATH_MIG:
    case IBV_EVENT_PATH_MIG_ERR:
    case IBV_EVENT_QP_LAST_WQE_REACHED: event->element.qp = (struct ibv_qp *)(uintptr_t)record.element; break;
    case IBV_EVENT_SRQ_ERR:
    case IBV_EVENT_SRQ_LIMIT_REACHED: event->element.srq = (struct ibv_srq *)(uintptr_t)record.element; break;
    default: event->element.port_num = (int)record.element; break;
    }
    return 0;
}
