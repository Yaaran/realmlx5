# SPDX-License-Identifier: BSD-3-Clause
# The DevX library for a realmlx5 port, and its check program.
add_library(realmlx5devx STATIC src/shim.c src/backend_iokit.c)
target_include_directories(realmlx5devx PUBLIC include)
target_compile_options(realmlx5devx PRIVATE -O2 -g ${REALMLX5_WARNINGS})
target_link_libraries(realmlx5devx INTERFACE ${REALMLX5_IOKIT})

add_executable(shim-check tools/shim_check.c)
target_compile_options(shim-check PRIVATE -O2 -g ${REALMLX5_WARNINGS})
target_link_libraries(shim-check PRIVATE realmlx5devx)

# A doorbell page across a sleep of the Mac (run by hand: it needs the sleep).
add_executable(sleep-check tools/sleep_check.c)
target_compile_options(sleep-check PRIVATE -O2 -g ${REALMLX5_WARNINGS})
target_link_libraries(sleep-check PRIVATE realmlx5devx)
