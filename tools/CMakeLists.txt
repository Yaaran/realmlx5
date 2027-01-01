# SPDX-License-Identifier: Apache-2.0
# One program, realmlx5: the port settings, and beside them the registry
# settings (set), the system's bond (bond), forwarding inside the card (hairpin)
# and the port check (check), each a source file with a main of its own that is given a name here.
add_library(realmlx5-part-set OBJECT realmlx5_set.c)
target_compile_definitions(realmlx5-part-set PRIVATE main=realmlx5_set_main)
target_compile_options(realmlx5-part-set PRIVATE -O2 ${REALMLX5_WARNINGS})
target_include_directories(realmlx5-part-set PRIVATE ${CMAKE_SOURCE_DIR}/driver/abi)

add_library(realmlx5-part-bond OBJECT bondcfg.c)
target_compile_definitions(realmlx5-part-bond PRIVATE main=realmlx5_bond_main)
target_compile_options(realmlx5-part-bond PRIVATE -O2)

# The port check through Apple's RDMA library; also built by itself as cx5-native-check for the runners.
add_library(realmlx5-part-check OBJECT ${CMAKE_SOURCE_DIR}/validation/mac/cx5_native_check.c)
target_compile_definitions(realmlx5-part-check PRIVATE main=realmlx5_check_main)
target_compile_options(realmlx5-part-check PRIVATE -O2 ${REALMLX5_WARNINGS})

# rdma-core's steering engine is compiled as lib/dr compiles it, without this project's warning set.
set(DR ${CMAKE_SOURCE_DIR}/lib/dr)
add_library(realmlx5-part-hairpin OBJECT ${DR}/tools/hairpin.c)
target_compile_definitions(realmlx5-part-hairpin PRIVATE main=realmlx5_hairpin_main)
target_include_directories(realmlx5-part-hairpin PRIVATE ${DR}/compat ${DR}/src/include ${DR}/src/dr)
target_compile_options(realmlx5-part-hairpin PRIVATE -O2 -g)
target_link_libraries(realmlx5-part-hairpin PRIVATE realmlx5dr)
set_target_properties(realmlx5-part-hairpin PROPERTIES C_STANDARD 17 C_EXTENSIONS ON)

# lib/dr carries verbs functions of its own (ibv_query_device and others, over
# the command channel) under the names Apple's library uses. The hairpin part
# and the libraries it needs are therefore linked into one object first, with
# only its entry point visible, so that the check part's calls reach librdma.
set(HAIRPIN_UNIT ${CMAKE_CURRENT_BINARY_DIR}/realmlx5-hairpin-unit.o)
add_custom_command(OUTPUT ${HAIRPIN_UNIT}
  COMMAND ${CMAKE_LINKER} -r -arch ${CMAKE_SYSTEM_PROCESSOR} -o ${HAIRPIN_UNIT} $<TARGET_OBJECTS:realmlx5-part-hairpin>
          $<TARGET_FILE:realmlx5dr> $<TARGET_FILE:realmlx5devx> -exported_symbol _realmlx5_hairpin_main
  DEPENDS realmlx5-part-hairpin realmlx5dr realmlx5devx $<TARGET_OBJECTS:realmlx5-part-hairpin>
  COMMAND_EXPAND_LISTS VERBATIM)

# The command list is one file: the tool prints it (realmlx5 help) and the manual page is made from it.
set(REALMLX5_HELP_HEADER ${CMAKE_CURRENT_BINARY_DIR}/realmlx5_help.h)
set(REALMLX5_MANUAL ${CMAKE_BINARY_DIR}/realmlx5.8)
add_custom_command(OUTPUT ${REALMLX5_HELP_HEADER} ${REALMLX5_MANUAL}
  COMMAND python3 ${CMAKE_CURRENT_SOURCE_DIR}/help_embed.py ${CMAKE_CURRENT_SOURCE_DIR}/realmlx5-help.txt ${REALMLX5_VERSION}
          ${REALMLX5_HELP_HEADER} ${REALMLX5_MANUAL}
  DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/help_embed.py ${CMAKE_CURRENT_SOURCE_DIR}/realmlx5-help.txt VERBATIM)

add_executable(realmlx5 realmlx5.c ${REALMLX5_HELP_HEADER} realmlx5_sriov_report.c $<TARGET_OBJECTS:realmlx5-part-set> $<TARGET_OBJECTS:realmlx5-part-bond>
  $<TARGET_OBJECTS:realmlx5-part-check> ${HAIRPIN_UNIT})
target_compile_options(realmlx5 PRIVATE -O2 ${REALMLX5_WARNINGS})
target_compile_definitions(realmlx5 PRIVATE "REALMLX5_VERSION=\"${REALMLX5_VERSION}\"")
target_include_directories(realmlx5 PRIVATE ${CMAKE_CURRENT_BINARY_DIR} ${CMAKE_BINARY_DIR})
add_dependencies(realmlx5 source_revision)
target_link_libraries(realmlx5 PRIVATE rdma ${REALMLX5_IOKIT} "-framework SystemConfiguration")
add_custom_target(realmlx5-tools DEPENDS realmlx5)
