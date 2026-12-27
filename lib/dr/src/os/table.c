/* What a caller outside the engine needs of an engine table. */
#include "mlx5dv_dr.h"
#include "realmlx5_dr.h"

struct rmx_obj *realmlx5_dr_table_obj(struct mlx5dv_dr_table *table) {
    return table && table->devx_obj ? table->devx_obj->priv : NULL;
}
