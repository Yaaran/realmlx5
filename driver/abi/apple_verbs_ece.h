/* SPDX-License-Identifier: Apache-2.0 */
/* Enhanced connection establishment (ECE) for applications on macOS.
 *
 * Apple's library exports ibv_set_ece and ibv_query_ece, with rdma-core's
 * signatures, but <infiniband/verbs.h> declares neither them nor struct
 * ibv_ece. This header does (layout and names are rdma-core's, used under
 * its BSD terms). Include it after <infiniband/verbs.h> or one of the
 * apple_verbs headers. On other systems it declares nothing.
 *
 * On a realmlx5 queue pair its process posts to, where the device has the
 * capability: ibv_query_ece answers the vendor (0x15b3) and the options the
 * device last answered; ibv_set_ece names the options the next
 * ibv_modify_qp carries to the device. Otherwise both answer EOPNOTSUPP.
 * Apple's ibv_set_ece itself refuses a vendor of 0.
 *
 * What ibv_query_ece answers after a transition is what was set: Apple's
 * modify call carries no reply from the driver. */
#ifndef REALMLX5_APPLE_VERBS_ECE_H
#define REALMLX5_APPLE_VERBS_ECE_H
#ifdef __APPLE__
#include <stdint.h>
struct ibv_qp;
struct ibv_ece {
    uint32_t vendor_id;
    uint32_t options;
    uint32_t comp_mask;
};
#ifdef __cplusplus
extern "C" {
#endif
int ibv_set_ece(struct ibv_qp *qp, struct ibv_ece *ece);
int ibv_query_ece(struct ibv_qp *qp, struct ibv_ece *ece);
#ifdef __cplusplus
}
#endif
#endif
#endif
