# SPDX-License-Identifier: Apache-2.0
# realmlx5: kernel extension, verbs provider, userspace libraries, tools and
# offline tests. Nothing here installs, loads or signs anything.
#
#   cmake -B build -G Ninja      configure (any generator)
#   cmake --build build          the driver, provider, libraries and tools
#   cmake --build build --target check       the offline tests
#   cmake --build build --target candidate   the enabled, signed copy in local/install
#   cmake --build build --target package     an installer package from that copy
cmake_minimum_required(VERSION 3.24)
project(realmlx5 VERSION 1.0 LANGUAGES C CXX)
# The version people see, and the same release in the form a kernel extension
# must use: macOS accepts only d, a, b and fc stages there, so the release
# candidate "rc" is "fc1". Change both together.
set(REALMLX5_VERSION 1.0rc2)
set(REALMLX5_KEXT_VERSION 1.0fc2)

if(NOT APPLE)
  message(FATAL_ERROR "realmlx5 builds on macOS. The Linux peer programs are built as docs/install.md describes.")
endif()

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
# Every product lands at the top of the build directory, where the install
# and package scripts and the validation runners look for it.
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR})
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR})
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR})
# File names compiled into a binary (assert, __FILE__) are relative to the
# source tree, so no build shows where it was checked out.
add_compile_options(-ffile-prefix-map=${CMAKE_SOURCE_DIR}/=)

set(REALMLX5_WARNINGS -Wall -Wextra -Werror)
set(REALMLX5_IOKIT "-framework IOKit" "-framework CoreFoundation")

execute_process(COMMAND xcrun --sdk macosx --show-sdk-path OUTPUT_VARIABLE REALMLX5_SDK OUTPUT_STRIP_TRAILING_WHITESPACE)
execute_process(COMMAND xcrun --sdk macosx --show-sdk-version OUTPUT_VARIABLE REALMLX5_SDK_VERSION OUTPUT_STRIP_TRAILING_WHITESPACE)
find_package(Python3 REQUIRED COMPONENTS Interpreter)

# The source revision, refreshed by every build and recorded in the kernel
# extension's Info.plist and in the candidate's manifest.
set(REALMLX5_REVISION_FILE ${CMAKE_BINARY_DIR}/source-revision.txt)
add_custom_target(source_revision
  COMMAND ${CMAKE_COMMAND} -DSRC=${CMAKE_SOURCE_DIR} -DOUT=${REALMLX5_REVISION_FILE} -P ${CMAKE_SOURCE_DIR}/tools/source-revision.cmake
  BYPRODUCTS ${REALMLX5_REVISION_FILE} ${REALMLX5_REVISION_FILE}.h VERBATIM)

# A production build (the default) has no test settings, no raw command to the
# card and no timing or trace readouts; -DREALMLX5_DEBUG=ON builds them into
# the driver and the tool (python3 tools/build.py native --debug). The driver
# says which it is in RealMLX5DebugBuild.
option(REALMLX5_DEBUG "Build the test settings, the raw command and the trace readouts" OFF)
if(REALMLX5_DEBUG)
  set(REALMLX5_DEBUG_VALUE 1)
else()
  set(REALMLX5_DEBUG_VALUE 0)
endif()
add_compile_definitions(REALMLX5_DEBUG=${REALMLX5_DEBUG_VALUE})

add_subdirectory(driver)
add_subdirectory(lib/devx)
add_subdirectory(lib/dr)
add_subdirectory(tools)
add_subdirectory(validation)

option(REALMLX5_TESTS "Define the offline tests (built and run by the check target)" ON)
if(REALMLX5_TESTS)
  enable_testing()
  add_subdirectory(tests)
endif()

# The enabled copy: local/install/RealMLX5CX5Native.kext with the personality
# settings below, ad-hoc signed, and a manifest of what it was made from.
# The build's own bundle stays disabled. A setting is NAME=VALUE for a key of
# the bundle's personality.
set(REALMLX5_CANDIDATE_SETTINGS "RealMLX5LabEnabled=true;RealMLX5UserQueues=true;RealMLX5UserBlueFlame=true"
    CACHE STRING "Personality settings of the candidate, NAME=VALUE separated by semicolons")
add_custom_target(candidate
  COMMAND /bin/bash ${CMAKE_SOURCE_DIR}/tools/candidate.sh ${CMAKE_BINARY_DIR} ${REALMLX5_CANDIDATE_SETTINGS}
  DEPENDS kext provider realmlx5devx realmlx5dr realmlx5-tools
  WORKING_DIRECTORY ${CMAKE_SOURCE_DIR} USES_TERMINAL VERBATIM)
add_custom_target(package
  COMMAND /bin/bash ${CMAKE_SOURCE_DIR}/tools/make-pkg.sh ${CMAKE_BINARY_DIR}/realmlx5-${REALMLX5_VERSION}.pkg
  WORKING_DIRECTORY ${CMAKE_SOURCE_DIR} USES_TERMINAL VERBATIM)

# One format for the project's own C and C++ (.clang-format), and the checks
# that keep it: `format` rewrites, `format-check` only reports, `lint` runs
# the static checks of tools/lint.sh.
add_custom_target(format COMMAND /bin/bash ${CMAKE_SOURCE_DIR}/tools/format.sh WORKING_DIRECTORY ${CMAKE_SOURCE_DIR} USES_TERMINAL VERBATIM)
add_custom_target(format-check COMMAND /bin/bash ${CMAKE_SOURCE_DIR}/tools/format.sh --check WORKING_DIRECTORY ${CMAKE_SOURCE_DIR} USES_TERMINAL VERBATIM)
add_custom_target(lint COMMAND /bin/bash ${CMAKE_SOURCE_DIR}/tools/lint.sh ${CMAKE_BINARY_DIR} WORKING_DIRECTORY ${CMAKE_SOURCE_DIR} USES_TERMINAL VERBATIM)
