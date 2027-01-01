/* SPDX-License-Identifier: Apache-2.0 */
/* A completion channel a process can wait on beside file descriptors.
 *
 * On macOS an ibv_comp_channel is not a descriptor: ibv_get_cq_event blocks
 * in the kernel and nothing can be handed to poll, select or kqueue. These
 * calls, in the realmlx5 provider library, give a channel a descriptor that
 * is readable while the channel has an event to take:
 *
 *     int fd = realmlx5_comp_channel_fd(channel);
 *     ... poll(fd) says readable ...
 *     while (!realmlx5_get_cq_event(channel, &cq, &context)) { ... ibv_ack_cq_events(cq, 1); }
 *
 * realmlx5_get_cq_event is ibv_get_cq_event for such a channel as Linux has
 * it on a non-blocking descriptor: it takes one event, or returns -1 with
 * errno EAGAIN when the channel has none. Take events only through it:
 * Apple's ibv_get_cq_event tells the provider nothing, so an event taken
 * that way leaves the descriptor readable.
 *
 * The descriptor is a kqueue: poll, select and another kqueue can watch it;
 * it is never read or written. It covers the completion queues created on
 * the channel before or after the call, of a context that maps its
 * completion queues (the default). Each event taken takes one reading away;
 * the descriptor becomes readable a moment before the event can be taken,
 * never after. Each channel uses one of the port's
 * command connections (32 a port, shared with DevX contexts).
 *
 * realmlx5_comp_channel_fd returns -1 with errno: EOPNOTSUPP where the
 * device has no completion interrupt or the channel is not this provider's,
 * EMFILE where the port has no connection left. Close with
 * realmlx5_comp_channel_fd_close before ibv_destroy_comp_channel; never
 * close() the descriptor. */
#pragma once
#ifdef __cplusplus
extern "C" {
#endif
struct ibv_comp_channel;
struct ibv_cq;
int realmlx5_comp_channel_fd(struct ibv_comp_channel *channel);
int realmlx5_get_cq_event(struct ibv_comp_channel *channel, struct ibv_cq **cq, void **cq_context);
void realmlx5_comp_channel_fd_close(struct ibv_comp_channel *channel);
#ifdef __cplusplus
}
#endif
