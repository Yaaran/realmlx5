# SPDX-License-Identifier: Apache-2.0
# The kernel extension and the verbs provider.

# ---- kernel extension -------------------------------------------------------
# CMake has no kernel-extension target, and these flags are the driver's ABI,
# so each object is compiled by an explicit command. The offline tests compile
# the shared sources with fewer of these.
set(KEXT_SOURCES
  kext/apple_registration.cpp kext/kernel_transport.cpp kext/kernel_transport_access.cpp
  kext/kernel_hca.cpp kext/apple_umem.cpp kext/registered_memory.cpp
  common/cx5_ethernet.cpp common/cx5_ethernet_queue.cpp common/cx5_ethernet_frame.cpp
  kext/apple_data_verbs.cpp kext/apple_provider.cpp kext/cq_mapping.cpp
  kext/rdma_network.cpp kext/rx_loan_pool.cpp kext/RealMLX5CX5Native.cpp kext/RealMLX5UserClient.cpp kext/module.cpp
  common/cx5_protocol.cpp common/cx5_verbs.cpp
  kext/ethernet_capabilities.cpp kext/ethernet_controller.cpp)

# Virtual functions (SR-IOV) are in the one build that is shipped. Making
# them reaches into the PCI family's private records, whose layout belongs to
# a macOS build: the code checks the build when asked to make any and refuses
# on one it does not know, so a Mac that never asks is not touched by it.
# -DREALMLX5_SRIOV=OFF still builds without it, to tell a fault apart.
option(REALMLX5_SRIOV "Build the virtual-function (SR-IOV) code" ON)
if(REALMLX5_SRIOV)
  set(REALMLX5_SRIOV_VALUE 1)
  set(REALMLX5_SRIOV_BUNDLE --sriov)
else()
  set(REALMLX5_SRIOV_VALUE 0)
  set(REALMLX5_SRIOV_BUNDLE)
endif()

if(NOT REALMLX5_SDK_VERSION MATCHES "^27\\.")
  message(WARNING "The kernel extension is pinned to the macOS 27 SDK (found ${REALMLX5_SDK_VERSION}); it is not built. The rest is.")
  add_custom_target(kext COMMAND ${CMAKE_COMMAND} -E echo "The kernel extension needs the macOS 27 SDK." COMMAND false)
else()
  set(KEXT_OBJECTS)
  foreach(source ${KEXT_SOURCES})
    get_filename_component(stem ${source} NAME_WE)
    set(object ${CMAKE_BINARY_DIR}/native-${stem}.o)
    list(APPEND KEXT_OBJECTS ${object})
    add_custom_command(OUTPUT ${object}
      COMMAND xcrun clang++ -arch arm64e -std=c++17 -mkernel -fapple-kext
              -O2 -fno-strict-aliasing -mgeneral-regs-only
              # A null from operator new must branch before construction for
              # the large pointer-containing driver objects.
              -fcheck-new
              -fno-exceptions -fno-rtti -DKERNEL -DKERNEL_PRIVATE
              "-DREALMLX5_VERSION=\"${REALMLX5_VERSION}\"" "-DREALMLX5_KEXT_VERSION=\"${REALMLX5_KEXT_VERSION}\""
              -DREALMLX5_SRIOV=${REALMLX5_SRIOV_VALUE} -DREALMLX5_DEBUG=${REALMLX5_DEBUG_VALUE}
              -include ${CMAKE_CURRENT_SOURCE_DIR}/kext/apple_vm_abi.hpp
              -Wall -Wextra -Werror -Wno-unused-parameter -Wno-deprecated-declarations
              -I${CMAKE_CURRENT_SOURCE_DIR}/common -I${CMAKE_CURRENT_SOURCE_DIR}/abi
              -isystem ${REALMLX5_SDK}/System/Library/Frameworks/Kernel.framework/Headers
              -ffile-prefix-map=${CMAKE_SOURCE_DIR}/=
              -MD -MF ${object}.d
              -c ${CMAKE_CURRENT_SOURCE_DIR}/${source} -o ${object}
      DEPENDS ${source} kext/apple_vm_abi.hpp DEPFILE ${object}.d
      COMMENT "Kernel object native-${stem}.o" VERBATIM)
  endforeach()
  # The bundle: linked, its imports checked, Info.plist written with every
  # lab setting off. tools/kext_bundle.py holds the checks.
  set(KEXT ${CMAKE_BINARY_DIR}/RealMLX5CX5Native.kext)
  add_custom_command(OUTPUT ${KEXT}/Contents/MacOS/RealMLX5CX5Native ${KEXT}/Contents/Info.plist
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tools/kext_bundle.py --out ${KEXT} --sdk ${REALMLX5_SDK}
            --version ${REALMLX5_KEXT_VERSION} --display-version ${REALMLX5_VERSION} --revision-file ${REALMLX5_REVISION_FILE} ${REALMLX5_SRIOV_BUNDLE} ${KEXT_OBJECTS}
    DEPENDS ${KEXT_OBJECTS} ${CMAKE_SOURCE_DIR}/tools/kext_bundle.py ${REALMLX5_REVISION_FILE}
    COMMENT "Kernel extension bundle" VERBATIM)
  add_custom_target(kext ALL DEPENDS ${KEXT}/Contents/MacOS/RealMLX5CX5Native)
  add_dependencies(kext source_revision)
endif()

# ---- verbs provider ---------------------------------------------------------
# Apple's RDMA library opens this file as the provider, and a program built
# against mlx5dv links it as `mlx5`: both must load the same image, so its
# install name is the installed path.
add_library(provider SHARED provider/user_provider.c provider/devx_verbs.c)
set_target_properties(provider PROPERTIES
  OUTPUT_NAME realmlx5-rdmav34 SUFFIX .so OSX_ARCHITECTURES arm64e
  INSTALL_NAME_DIR /usr/local/lib/rdma BUILD_WITH_INSTALL_NAME_DIR ON)
target_compile_options(provider PRIVATE ${REALMLX5_WARNINGS} -O2)
target_link_libraries(provider PRIVATE rdma ${REALMLX5_IOKIT})
