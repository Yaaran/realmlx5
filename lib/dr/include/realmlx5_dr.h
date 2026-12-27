/* realmlx5-dr: rdma-core's mlx5 software steering (mlx5dv_dr_*) on a port
 * opened through the realmlx5 DevX shim. The steering calls themselves are
 * rdma-core's, declared in mlx5dv.h. */
#ifndef REALMLX5_DR_H
#define REALMLX5_DR_H
struct rmx_ctx;
struct ibv_context;
/* The context mlx5dv_dr_domain_create takes. The port must have been given
 * the steering capability (rmx_steering) and stays the caller's: closing
 * this does not close it. NULL with errno on failure. */
struct ibv_context *realmlx5_dr_open(struct rmx_ctx *port, const char *name);
/* After every domain made on it is destroyed. */
void realmlx5_dr_close(struct ibv_context *context);

/* For a caller that makes its own objects through the shim and wants the
 * engine to use them (a TIR as a rule's destination, a flow counter): the
 * object in the form the engine's action calls take. `in` and `out` are the
 * first 16 bytes of the command that made it and of its answer. The shim's
 * object stays the caller's; realmlx5_dr_unwrap frees only the wrapper. */
struct rmx_obj;
struct mlx5dv_devx_obj;
struct mlx5dv_dr_table;
struct mlx5dv_devx_obj *realmlx5_dr_wrap(struct ibv_context *context, struct rmx_obj *object, const void *in,
                                         const void *out);
void realmlx5_dr_unwrap(struct mlx5dv_devx_obj *wrapper);
/* The shim's object of a table above level 0, for a rule the caller writes
 * into the port's first table itself (struct rmx_rule_action.table). NULL
 * for table 0. */
struct rmx_obj *realmlx5_dr_table_obj(struct mlx5dv_dr_table *table);
#endif
