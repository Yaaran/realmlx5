#!/bin/sh
# Budget-48 RX shard-poll regression (guarded system-Ethernet + experimental
# software-LRO target): real Hca + fake firmware transport, one fresh queue
# generation per MTU/ownership variant, managed and unmanaged both run by
# default. Sanitizers on; the run must exit 0.
#
# Warnings are not errors on this target only because the included rig TU
# carries unused-variable noise,
# the same suppression precedent as the carrier fixture's private-field rule.
set -e
mkdir -p build
clang++ -std=c++17 -O2 -fno-strict-aliasing -Wall -Wextra \
  -fsanitize=address,undefined -g \
  -DCX5_NATIVE_TEST \
  -Idriver/common -Idriver/abi -Idriver/kext -Itests/fakes \
  driver/common/cx5_protocol.cpp driver/common/cx5_verbs.cpp driver/common/cx5_ethernet_queue.cpp \
  driver/common/cx5_ethernet_frame.cpp driver/kext/kernel_hca.cpp driver/kext/apple_data_verbs.cpp \
  driver/kext/kernel_transport_access.cpp tests/fakes/fake_kernel_transport.cpp \
  tests/fixtures/budget48_shard/test_budget48_shard.cpp -o build/test-budget48-shard
build/test-budget48-shard
