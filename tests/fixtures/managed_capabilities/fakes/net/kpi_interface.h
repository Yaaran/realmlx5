/* Offline stand-in for <net/kpi_interface.h>, TEST COMPILE ONLY.
 * Every constant is pinned to the receipt taken from the target kernel
 * (kernel 26B131, IFNET header c7a51af1…): no implementation is copied, the
 * store behind these declarations is scripted by
 * tests/fixtures/managed_capabilities/fake_kpi_ifnet.cpp. */
#pragma once
#include <stdint.h>
#include <stddef.h>
#include <sys/errno.h>
#include <sys/socket.h>

typedef struct fake_ifnet *ifnet_t;
typedef uint32_t ifnet_offload_t;

enum : uint32_t {
    IFNET_CSUM_IP = 0x00000001,
    IFNET_CSUM_TCP = 0x00000002,
    IFNET_CSUM_UDP = 0x00000004,
    IFNET_CSUM_FRAGMENT = 0x00000008,
    IFNET_CSUM_TCPIPV6 = 0x00000020,
    IFNET_CSUM_UDPIPV6 = 0x00000040,
    IFNET_TSO_IPV4 = 0x00200000,
    IFNET_TSO_IPV6 = 0x00400000,
    IFNET_LRO = 0x10000000,
    IFNET_RX_CSUM = 0x20000000, /* request-only: never readable */
    IFNET_LRO_NUM_SEG = 0x40000000,
};

/* 26B131: ifnet_set_offload +0x3c-48 and ifnet_offload +0xc-14 both mask
 * assists with 0xd3f330ff, so IFNET_RX_CSUM never appears in a read. */
#define FAKE_IFNET_ASSIST_MASK 0xd3f330ffu

uint32_t ifnet_offload(ifnet_t);
errno_t ifnet_set_offload(ifnet_t, ifnet_offload_t);
uint32_t ifnet_capabilities_supported(ifnet_t);
uint32_t ifnet_capabilities_enabled(ifnet_t);
errno_t ifnet_set_capabilities_supported(ifnet_t, uint32_t requested, uint32_t mask);
errno_t ifnet_set_capabilities_enabled(ifnet_t, uint32_t requested, uint32_t mask);
unsigned int ifnet_mtu(ifnet_t);
uint8_t ifnet_hdrlen(ifnet_t);
errno_t ifnet_get_tso_mtu(ifnet_t, sa_family_t family, uint32_t *tso_mtu);
errno_t ifnet_set_tso_mtu(ifnet_t, sa_family_t family, uint32_t tso_mtu);
