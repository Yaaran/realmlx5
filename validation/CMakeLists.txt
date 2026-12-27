# Programs that exercise an installed driver on real hardware. Building them
# touches nothing; several of the same sources build on the Linux peer.
function(validation_program name source)
  add_executable(${name} ${source})
  target_compile_options(${name} PRIVATE ${REALMLX5_WARNINGS} ${ARGN})
  add_dependencies(realmlx5-tools ${name})
endfunction()

# Standard verbs only.
validation_program(cx5-native-check mac/cx5_native_check.c)
validation_program(native-verbs-peer verbs_peer.c)
foreach(program cq-map-check user-queue-check object-limit-check verbs-extras-check verbs-window-check
        verbs-xrc-check verbs-dc-check verbs-ud-check verbs-uc-check lifecycle-client)
  string(REPLACE "-" "_" source ${program})
  validation_program(${program} mac/${source}.c -O2)
endforeach()
validation_program(realmlx5-bw bandwidth/realmlx5_bw.c -O2)
foreach(program cx5-native-check native-verbs-peer cq-map-check user-queue-check object-limit-check verbs-extras-check
        verbs-window-check verbs-xrc-check verbs-dc-check verbs-ud-check verbs-uc-check lifecycle-client realmlx5-bw)
  target_link_libraries(${program} PRIVATE rdma)
endforeach()

# The mlx5dv calls, linked against the provider itself as a program built for
# rdma-core's libmlx5 is. The provider is named before librdma on purpose:
# Apple's librdma also offers mlx5dv_* names (its own mlx5 library's, which do
# not know this device), and the linker binds each name to the first library
# that has it.
foreach(program verbs-devx-move-check verbs-raw-check verbs-wait-check)
  string(REPLACE "-" "_" source ${program})
  validation_program(${program} mac/${source}.c -O2)
  target_link_libraries(${program} PRIVATE provider rdma)
endforeach()

# Two processes: one tries to reach the other's queue pair by its number.
validation_program(qp-isolation-check mac/qp_isolation_check.c -O2)
target_include_directories(qp-isolation-check PRIVATE ${CMAKE_SOURCE_DIR}/driver/abi)
target_link_libraries(qp-isolation-check PRIVATE provider rdma ${REALMLX5_IOKIT})

# A process's own firmware command channel.
foreach(program devx-check devx-frame)
  string(REPLACE "-" "_" source ${program})
  validation_program(${program} mac/${source}.c -O2)
  target_include_directories(${program} PRIVATE ${CMAKE_SOURCE_DIR}/driver/abi)
  target_link_libraries(${program} PRIVATE ${REALMLX5_IOKIT})
endforeach()
