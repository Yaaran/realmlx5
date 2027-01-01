# Offline tests: no card, no driver, no privilege. `check` builds and runs
# them. Every test is built with the sanitizers and run with a library that
# turns a failed assert into a plain exit, so a failure never raises a macOS
# crash dialog.
set(R ${CMAKE_SOURCE_DIR})
set(SAN -fsanitize=address,undefined)
set(BASE -O2 -g ${REALMLX5_WARNINGS})
set(CXXBASE -O2 -g -fno-strict-aliasing ${REALMLX5_WARNINGS})
set(DRIVER_INCLUDES ${R}/driver/common ${R}/driver/abi)
set(KEXT_INCLUDES ${DRIVER_INCLUDES} ${R}/driver/kext)
# Several tests keep more than one queue on the stack, which with the
# sanitizers' frames needs more than the default 8 MiB.
set(BIG_STACK -Wl,-stack_size,0x10000000)

add_library(abort_guard SHARED EXCLUDE_FROM_ALL support/abort_guard.c)
set(TEST_ENVIRONMENT
  "DYLD_INSERT_LIBRARIES=$<TARGET_FILE:abort_guard>"
  "ASAN_OPTIONS=abort_on_error=0:halt_on_error=1:detect_leaks=0"
  "UBSAN_OPTIONS=halt_on_error=1:abort_on_error=0")
set(TEST_TARGETS abort_guard)

# offline_test(NAME [SANITIZER s] [TIMEOUT seconds] [STACK] SOURCES ... [INCLUDES ...] [DEFINES ...] [OPTIONS ...] [LIBS ...])
function(offline_test name)
  cmake_parse_arguments(T "STACK" "SANITIZER;TIMEOUT" "SOURCES;INCLUDES;DEFINES;OPTIONS;LIBS" ${ARGN})
  if(NOT T_SANITIZER)
    set(T_SANITIZER address,undefined)
  endif()
  if(NOT T_TIMEOUT)
    set(T_TIMEOUT 900)
  endif()
  add_executable(${name} EXCLUDE_FROM_ALL ${T_SOURCES})
  target_include_directories(${name} PRIVATE ${T_INCLUDES})
  target_compile_definitions(${name} PRIVATE ${T_DEFINES})
  target_compile_options(${name} PRIVATE -fsanitize=${T_SANITIZER} ${T_OPTIONS})
  target_link_options(${name} PRIVATE -fsanitize=${T_SANITIZER})
  if(T_STACK)
    target_link_options(${name} PRIVATE ${BIG_STACK})
  endif()
  target_link_libraries(${name} PRIVATE ${T_LIBS})
  add_test(NAME ${name} COMMAND ${name} WORKING_DIRECTORY ${R})
  set_tests_properties(${name} PROPERTIES ENVIRONMENT "${TEST_ENVIRONMENT}" TIMEOUT ${T_TIMEOUT})
  set(TEST_TARGETS ${TEST_TARGETS} ${name} PARENT_SCOPE)
endfunction()
function(python_test script)
  get_filename_component(name ${script} NAME_WE)
  add_test(NAME ${name} COMMAND ${Python3_EXECUTABLE} -B ${R}/${script} WORKING_DIRECTORY ${R})
  set_tests_properties(${name} PROPERTIES TIMEOUT 900)
endfunction()

# ---- sources shared by several tests, compiled once -------------------------
# The device logic, as the unit tests see it.
add_library(test_common OBJECT EXCLUDE_FROM_ALL
  ${R}/driver/common/cx5_protocol.cpp ${R}/driver/common/cx5_verbs.cpp ${R}/driver/common/cx5_ethernet.cpp
  ${R}/driver/common/cx5_ethernet_frame.cpp ${R}/driver/common/cx5_ethernet_queue.cpp)
target_include_directories(test_common PRIVATE ${DRIVER_INCLUDES})
target_compile_options(test_common PRIVATE ${SAN} ${CXXBASE})
# The real HCA implementation and codec over simulated firmware and MMIO.
# Unused private transport fields are expected only in this test double.
set(NATIVE_OPTIONS ${CXXBASE} -Wno-unused-private-field)
set(NATIVE_INCLUDES ${KEXT_INCLUDES} ${R}/tests/fakes)
add_library(test_native OBJECT EXCLUDE_FROM_ALL
  ${R}/driver/common/cx5_protocol.cpp ${R}/driver/common/cx5_verbs.cpp ${R}/driver/common/cx5_ethernet_queue.cpp
  ${R}/driver/common/cx5_ethernet_frame.cpp ${R}/driver/kext/kernel_hca.cpp ${R}/driver/kext/apple_data_verbs.cpp
  ${R}/driver/kext/kernel_transport_access.cpp fakes/fake_kernel_transport.cpp)
add_library(test_native_provider OBJECT EXCLUDE_FROM_ALL
  ${R}/driver/kext/apple_provider.cpp ${R}/driver/kext/cq_mapping.cpp ${R}/driver/kext/registered_memory.cpp)
foreach(objects test_native test_native_provider)
  target_include_directories(${objects} PRIVATE ${NATIVE_INCLUDES})
  target_compile_definitions(${objects} PRIVATE CX5_NATIVE_TEST)
  target_compile_options(${objects} PRIVATE ${SAN} ${NATIVE_OPTIONS})
endforeach()

# The project's own sources are formatted as .clang-format says.
add_test(NAME format COMMAND /bin/bash ${R}/tools/format.sh --check WORKING_DIRECTORY ${R})

# ---- unit tests ---------------------------------------------------------------
python_test(tests/tools/test_compare_apple_build.py)
offline_test(test-apple-build-ids-c SOURCES unit/test_apple_build_ids.c INCLUDES ${DRIVER_INCLUDES} OPTIONS ${BASE})
# The same header as C++.
add_custom_command(OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/test_apple_build_ids.cpp
  COMMAND ${CMAKE_COMMAND} -E copy ${CMAKE_CURRENT_SOURCE_DIR}/unit/test_apple_build_ids.c ${CMAKE_CURRENT_BINARY_DIR}/test_apple_build_ids.cpp
  DEPENDS unit/test_apple_build_ids.c VERBATIM)
offline_test(test-apple-build-ids-c++ SOURCES ${CMAKE_CURRENT_BINARY_DIR}/test_apple_build_ids.cpp INCLUDES ${DRIVER_INCLUDES} OPTIONS ${BASE})
foreach(name command_wait pointer_index wire_credit lag)
  offline_test(test-${name} SOURCES unit/test_${name}.cpp INCLUDES ${DRIVER_INCLUDES} OPTIONS ${BASE})
endforeach()
offline_test(test-command-queue-ownership SOURCES unit/test_command_queue_ownership.cpp INCLUDES ${KEXT_INCLUDES} OPTIONS ${BASE})
offline_test(test-device-identity SOURCES unit/test_device_identity.c INCLUDES ${DRIVER_INCLUDES} OPTIONS ${BASE})
offline_test(test-sriov SOURCES unit/test_sriov.c INCLUDES ${DRIVER_INCLUDES} OPTIONS ${BASE})
offline_test(test-sriov-report SOURCES unit/test_sriov_report.c ${R}/tools/realmlx5_sriov_report.c INCLUDES ${DRIVER_INCLUDES} ${R}/tools OPTIONS ${BASE})
offline_test(test-user-completion SOURCES unit/test_user_completion.c INCLUDES ${DRIVER_INCLUDES} OPTIONS ${BASE})
foreach(name protocol mailboxes verbs user_mkey work_queue ethernet ethernet_frame ethernet_offload)
  offline_test(test-${name} SOURCES unit/test_${name}.cpp $<TARGET_OBJECTS:test_common> INCLUDES ${DRIVER_INCLUDES} OPTIONS ${CXXBASE})
endforeach()
# rx_ring_checksum holds two 64 x 64 KiB receive rings at once.
offline_test(test-ethernet_queue STACK SOURCES unit/test_ethernet_queue.cpp $<TARGET_OBJECTS:test_common> INCLUDES ${DRIVER_INCLUDES} OPTIONS ${CXXBASE})
offline_test(test-kernel-hca STACK SOURCES unit/test_kernel_hca.cpp $<TARGET_OBJECTS:test_native>
  INCLUDES ${NATIVE_INCLUDES} DEFINES CX5_NATIVE_TEST OPTIONS ${NATIVE_OPTIONS})
offline_test(test-apple-provider STACK SOURCES unit/test_apple_provider.cpp $<TARGET_OBJECTS:test_native> $<TARGET_OBJECTS:test_native_provider>
  INCLUDES ${NATIVE_INCLUDES} DEFINES CX5_NATIVE_TEST OPTIONS ${NATIVE_OPTIONS})
offline_test(test-user-post SOURCES unit/test_user_post.cpp ${R}/driver/common/cx5_protocol.cpp ${R}/driver/common/cx5_verbs.cpp
  INCLUDES ${DRIVER_INCLUDES} OPTIONS ${CXXBASE})
# Includes the real userspace provider, substitutes only command polling, and
# uses ordinary memory for mappings; no device is opened or accessed.
offline_test(test-user-provider SOURCES unit/test_user_provider.c OPTIONS ${BASE} LIBS rdma)
python_test(tests/tools/test_native_observer_marker.py)
python_test(tests/tools/test_native_endpoint.py)
# The real startup-profile tool against a simulated registry, without IOKit.
add_library(realmlx5_set_main OBJECT EXCLUDE_FROM_ALL ${R}/tools/realmlx5_set.c)
target_compile_definitions(realmlx5_set_main PRIVATE main=realmlx5_set_main)
target_include_directories(realmlx5_set_main PRIVATE ${DRIVER_INCLUDES})
target_compile_options(realmlx5_set_main PRIVATE ${SAN} ${BASE} -fno-omit-frame-pointer)
offline_test(test-startup-profile-cli SOURCES unit/test_startup_profile_cli.c fakes/fake_iokit_registry.c $<TARGET_OBJECTS:realmlx5_set_main>
  INCLUDES ${DRIVER_INCLUDES} OPTIONS ${BASE} -fno-omit-frame-pointer LIBS "-framework CoreFoundation")
foreach(name lifecycle_torture bw_tools bw_guard ndp_neighbor g6_neighbor_learning cli_ready_neighbors bw_payload bw_payload_trial)
  python_test(tests/tools/test_${name}.py)
endforeach()

# ---- fixtures: driver code extracted or compiled apart from the kernel --------
set(MULTICAST ${CMAKE_CURRENT_BINARY_DIR}/managed_multicast)
set(MULTICAST_FILES api fields impl private structs support)
list(TRANSFORM MULTICAST_FILES PREPEND ${MULTICAST}/generated_managed_)
list(TRANSFORM MULTICAST_FILES APPEND .inc)
add_custom_command(OUTPUT ${MULTICAST_FILES} ${MULTICAST}/generated_network_path.inc
  COMMAND ${Python3_EXECUTABLE} -I -B ${CMAKE_CURRENT_SOURCE_DIR}/fixtures/managed_multicast/extract_managed_multicast.py --out ${MULTICAST}
  DEPENDS fixtures/managed_multicast/extract_managed_multicast.py ${R}/driver/kext/rdma_network.hpp ${R}/driver/kext/rdma_network.cpp
          ${R}/driver/kext/managed_multicast.hpp VERBATIM)
set(STATS ${CMAKE_CURRENT_BINARY_DIR}/managed_stats)
set(STATS_FILES ${STATS}/generated_stats_path.inc ${STATS}/generated_stats_decls.inc ${STATS}/generated_stats_impl.inc)
add_custom_command(OUTPUT ${STATS_FILES}
  COMMAND ${Python3_EXECUTABLE} -I -B ${CMAKE_CURRENT_SOURCE_DIR}/fixtures/managed_stats/extract_managed_stats.py --out ${STATS}
  DEPENDS fixtures/managed_stats/extract_managed_stats.py ${R}/driver/kext/rdma_network.hpp ${R}/driver/kext/rdma_network.cpp VERBATIM)

offline_test(test-carrier-port STACK SOURCES fixtures/carrier_port/test_carrier_port.cpp $<TARGET_OBJECTS:test_native> $<TARGET_OBJECTS:test_native_provider>
  INCLUDES ${NATIVE_INCLUDES} DEFINES CX5_NATIVE_TEST OPTIONS ${NATIVE_OPTIONS})
offline_test(test-managed-multicast
  SOURCES fixtures/managed_multicast/test_managed_multicast.cpp fixtures/managed_multicast/fake_multicast_bsd.cpp
          $<TARGET_OBJECTS:test_common> ${MULTICAST_FILES} ${MULTICAST}/generated_network_path.inc
  INCLUDES ${KEXT_INCLUDES} ${MULTICAST} OPTIONS ${CXXBASE})
foreach(name managed-capabilities managed-capabilities-mtu)
  string(REPLACE "-" "_" source ${name})
  offline_test(test-${name} TIMEOUT 15
    SOURCES fixtures/managed_capabilities/test_${source}.cpp ${R}/driver/kext/ethernet_capabilities.cpp fixtures/managed_capabilities/fake_kpi_ifnet.cpp
    INCLUDES ${NATIVE_INCLUDES} fixtures/managed_capabilities fixtures/managed_capabilities/fakes OPTIONS ${NATIVE_OPTIONS})
endforeach()
# The queue code with its frame and protocol closure only; dead-stripping
# drops the firmware-encoder references this fixture never calls.
offline_test(test-managed-stats TIMEOUT 15
  SOURCES fixtures/managed_stats/test_managed_stats.cpp fixtures/managed_stats/fake_stats_bsd.cpp
          ${R}/driver/common/cx5_protocol.cpp ${R}/driver/common/cx5_ethernet_frame.cpp ${R}/driver/common/cx5_ethernet.cpp
          ${R}/driver/common/cx5_ethernet_queue.cpp ${STATS_FILES}
  INCLUDES ${KEXT_INCLUDES} fixtures/managed_stats ${STATS} fixtures/rx_handoff/fakes OPTIONS ${CXXBASE} LIBS -Wl,-dead_strip)
# Real threads on the production lane class: order, ownership, overflow and
# join, once under the address and once under the thread sanitizer.
offline_test(test-rx-handoff-address TIMEOUT 60 SOURCES fixtures/rx_handoff/test_rx_handoff.cpp
  INCLUDES ${R}/driver/kext fixtures/rx_handoff/fakes OPTIONS ${CXXBASE})
offline_test(test-rx-handoff-thread SANITIZER thread TIMEOUT 60 SOURCES fixtures/rx_handoff/test_rx_handoff.cpp
  INCLUDES ${R}/driver/kext fixtures/rx_handoff/fakes OPTIONS ${CXXBASE})
# Which pairs of functions a managed MTU change may treat as one host's card.
offline_test(test-scope-pair TIMEOUT 30 SOURCES fixtures/managed_scope/test_scope_pair.cpp INCLUDES ${R}/driver/kext OPTIONS ${CXXBASE})
# Which path an MTU change takes for what the registry shows (one function
# alone, a sibling that is not ours, both functions ours) and what each accepts.
offline_test(test-scope-single TIMEOUT 30 SOURCES fixtures/managed_scope/test_scope_single.cpp INCLUDES ${R}/driver/kext OPTIONS ${CXXBASE})

# ---- the DevX library against a stand-in for the driver -------------------------
offline_test(test-devx-shim STACK
  SOURCES ${R}/lib/devx/tests/test_shim.c ${R}/lib/devx/tests/fake_backend.c ${R}/lib/devx/src/shim.c ${R}/lib/devx/src/backend_iokit.c
  INCLUDES ${R}/lib/devx/include OPTIONS ${BASE} LIBS ${REALMLX5_IOKIT})
# The layer under rdma-core's steering engine, against the same stand-in:
# what it tells the engine of a card with steering format 1 and which
# steering memory it asks for. rdma-core's headers are GNU C.
offline_test(test-dr-os
  SOURCES ${R}/lib/dr/tests/test_os.c ${R}/lib/devx/tests/fake_backend.c
  INCLUDES ${R}/lib/dr/compat ${R}/lib/dr/src/include ${R}/lib/dr/src/dr ${R}/lib/dr/include ${R}/lib/devx/tests
  OPTIONS -O2 -g -std=gnu17 LIBS realmlx5dr)

add_custom_target(check
  COMMAND ${CMAKE_CTEST_COMMAND} --output-on-failure
  DEPENDS ${TEST_TARGETS} WORKING_DIRECTORY ${CMAKE_BINARY_DIR} USES_TERMINAL VERBATIM)
