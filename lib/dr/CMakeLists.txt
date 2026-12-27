# rdma-core's mlx5 software steering engine over the DevX library. The files
# in src/dr and src/include are rdma-core's, unchanged (see PROVENANCE); they
# are GNU C, so this directory does not use the project's strict C11.
set(CMAKE_C_EXTENSIONS ON)
set(CMAKE_C_STANDARD 17)
set(DR_ENGINE action arg buddy crc32 dbg devx domain icm_pool matcher ptrn rule send
    ste_v0 ste_v1 ste_v2 ste_v3 ste table vports)
list(TRANSFORM DR_ENGINE PREPEND src/dr/dr_)
list(TRANSFORM DR_ENGINE APPEND .c)
add_library(realmlx5dr STATIC ${DR_ENGINE} src/os/os.c src/os/table.c
  src/include/ccan/list.c src/include/ccan/ilog.c src/include/util/bitmap.c)
target_include_directories(realmlx5dr PRIVATE compat src/include src/dr PUBLIC include)
target_compile_options(realmlx5dr PRIVATE -O2 -g)
target_link_libraries(realmlx5dr PUBLIC realmlx5devx)

# Two programs that need a card. Forwarding inside the card without DPDK
# (tools/hairpin.c) is built into the realmlx5 tool, in tools/CMakeLists.txt.
foreach(program first_rule:tests/first_rule.c tx_domain:tests/tx_domain.c)
  string(REPLACE ":" ";" pair ${program})
  list(GET pair 0 name)
  list(GET pair 1 source)
  add_executable(${name} ${source})
  target_include_directories(${name} PRIVATE compat src/include src/dr)
  target_compile_options(${name} PRIVATE -O2 -g)
  target_link_libraries(${name} PRIVATE realmlx5dr)
endforeach()
