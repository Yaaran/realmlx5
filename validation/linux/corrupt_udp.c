/* Deliberately corrupt UDP sender for the receive-checksum gate.
 *
 * Sends Ethernet/IPv4/UDP datagrams whose L4 checksum is wrong (or right, with
 * --valid as a positive control) from a raw AF_PACKET socket. The receiving
 * driver must never report a checksum claim for a corrupt datagram: with
 * receive checksum reporting advertised, a false claim makes BSD accept the
 * corrupt payload instead of dropping it.
 *
 * Usage:
 *   corrupt-udp IFACE DEST_MAC DEST_IP SRC_IP PORT COUNT [--valid]
 *
 * Needs CAP_NET_RAW (run as root or setcap cap_net_raw+ep).
 */
#include <arpa/inet.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

static int parse_mac(const char *text, unsigned char mac[6]) {
    unsigned values[6];
    if (sscanf(text, "%x:%x:%x:%x:%x:%x", &values[0], &values[1], &values[2], &values[3], &values[4], &values[5]) != 6)
        return -1;
    for (int index = 0; index < 6; ++index)
        mac[index] = (unsigned char)values[index];
    return 0;
}

static unsigned short fold(unsigned long sum) {
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    return (unsigned short)~sum;
}

static unsigned short checksum(const unsigned char *data, size_t bytes, unsigned long seed) {
    unsigned long sum = seed;
    for (size_t index = 0; index + 1 < bytes; index += 2)
        sum += (unsigned long)((data[index] << 8) | data[index + 1]);
    if (bytes & 1) sum += (unsigned long)(data[bytes - 1] << 8);
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    return (unsigned short)sum;
}

int main(int argc, char **argv) {
    if (argc < 7 || argc > 8) {
        fprintf(stderr, "usage: %s IFACE DEST_MAC DEST_IP SRC_IP PORT COUNT [--valid]\n", argv[0]);
        return 2;
    }
    const char *iface = argv[1];
    unsigned char destination[6], source[6];
    if (parse_mac(argv[2], destination)) {
        fprintf(stderr, "bad destination MAC\n");
        return 2;
    }
    struct in_addr dest_ip, src_ip;
    if (inet_aton(argv[3], &dest_ip) == 0 || inet_aton(argv[4], &src_ip) == 0) {
        fprintf(stderr, "bad address\n");
        return 2;
    }
    const unsigned port = (unsigned)strtoul(argv[5], NULL, 0);
    const unsigned count = (unsigned)strtoul(argv[6], NULL, 0);
    const int valid = argc == 8 && strcmp(argv[7], "--valid") == 0;

    int socket_fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (socket_fd < 0) {
        perror("socket");
        return 1;
    }
    struct ifreq request;
    memset(&request, 0, sizeof request);
    snprintf(request.ifr_name, sizeof request.ifr_name, "%s", iface);
    if (ioctl(socket_fd, SIOCGIFHWADDR, &request) < 0) {
        perror("SIOCGIFHWADDR");
        return 1;
    }
    memcpy(source, request.ifr_hwaddr.sa_data, 6);
    if (ioctl(socket_fd, SIOCGIFINDEX, &request) < 0) {
        perror("SIOCGIFINDEX");
        return 1;
    }
    struct sockaddr_ll target;
    memset(&target, 0, sizeof target);
    target.sll_family = AF_PACKET;
    target.sll_ifindex = request.ifr_ifindex;
    target.sll_halen = 6;
    memcpy(target.sll_addr, destination, 6);

    const unsigned payload = 32;
    unsigned char frame[14 + 20 + 8 + 32];
    unsigned total = 14 + 20 + 8 + payload;
    memset(frame, 0, sizeof frame);
    memcpy(frame, destination, 6);
    memcpy(frame + 6, source, 6);
    frame[12] = ETH_P_IP >> 8;
    frame[13] = ETH_P_IP & 0xff;
    unsigned char *ip = frame + 14;
    ip[0] = 0x45;
    ip[2] = (unsigned char)((20 + 8 + payload) >> 8);
    ip[3] = (unsigned char)(20 + 8 + payload);
    ip[4] = 0x12; // nonzero identification
    ip[5] = 0x34;
    ip[8] = 64;
    ip[9] = IPPROTO_UDP;
    memcpy(ip + 12, &src_ip, 4);
    memcpy(ip + 16, &dest_ip, 4);
    const unsigned short ip_sum = fold(checksum(ip, 20, 0));
    ip[10] = (unsigned char)(ip_sum >> 8);
    ip[11] = (unsigned char)ip_sum;
    unsigned char *udp = ip + 20;
    // Source port, destination port, length, checksum - in that order. A zero
    // source port is itself invalid enough for the stack to drop the datagram
    // before it ever considers the checksum.
    const unsigned source_port = 40000;
    udp[0] = (unsigned char)(source_port >> 8);
    udp[1] = (unsigned char)source_port;
    udp[2] = (unsigned char)(port >> 8);
    udp[3] = (unsigned char)port;
    udp[4] = (unsigned char)((8 + payload) >> 8);
    udp[5] = (unsigned char)(8 + payload);
    for (unsigned index = 0; index < payload; ++index)
        udp[8 + index] = (unsigned char)(0xc0 + index);

    // Pseudo header + UDP, exactly as the sender's stack would compute it.
    unsigned char pseudo[12 + 8 + 32];
    memcpy(pseudo, &src_ip, 4);
    memcpy(pseudo + 4, &dest_ip, 4);
    pseudo[8] = 0;
    pseudo[9] = IPPROTO_UDP;
    pseudo[10] = (unsigned char)((8 + payload) >> 8);
    pseudo[11] = (unsigned char)(8 + payload);
    memcpy(pseudo + 12, udp, 8);
    memset(pseudo + 20, 0, payload);
    for (unsigned index = 0; index < payload; ++index)
        pseudo[20 + index] = udp[8 + index];
    const unsigned short udp_sum = fold(checksum(pseudo, sizeof pseudo, 0));
    udp[6] = (unsigned char)(udp_sum >> 8);
    udp[7] = (unsigned char)udp_sum;
    if (!valid) {
        // Flip the checksum so the datagram is definitively invalid; 0x0000
        // would mean "no checksum" for IPv4, which is not what we test.
        unsigned short broken = (unsigned short)(udp_sum ^ 0xffff);
        if (broken == 0) broken = 1;
        udp[6] = (unsigned char)(broken >> 8);
        udp[7] = (unsigned char)broken;
    }

    for (unsigned index = 0; index < count; ++index) {
        if (sendto(socket_fd, frame, total, 0, (struct sockaddr *)&target, sizeof target) != (ssize_t)total) {
            perror("sendto");
            return 1;
        }
        usleep(200);
    }
    printf("corrupt-udp sent=%u valid=%d port=%u\n", count, valid, port);
    close(socket_fd);
    return 0;
}
