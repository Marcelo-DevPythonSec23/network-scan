#include <stdint.h>
#include <string.h>

#ifdef _WIN32
#define EXPORT __declspec(dllexport)
#else
#define EXPORT
#endif

/* Returns 1 if buffer looks like Ethernet+IPv4+TCP, else 0.
 * Outputs: src_ip, dst_ip, src_port, dst_port, tcp_flags, payload_len.
 * All integers are in host byte order where relevant. */
EXPORT int ns_parse_ipv4_tcp(const uint8_t *data, uint32_t len,
                             uint32_t *src_ip, uint32_t *dst_ip,
                             uint16_t *src_port, uint16_t *dst_port,
                             uint8_t *tcp_flags, uint32_t *payload_len) {
    if (!data || len < 14 + 20 + 20) return 0;
    uint16_t ethertype = ((uint16_t)data[12] << 8) | data[13];
    if (ethertype != 0x0800) return 0;
    const uint8_t *ip = data + 14;
    uint8_t ver_ihl = ip[0];
    uint8_t version = ver_ihl >> 4;
    uint8_t ihl = (ver_ihl & 0x0F) * 4;
    if (version != 4 || ihl < 20) return 0;
    if (len < 14 + (uint32_t)ihl + 20) return 0;
    uint8_t proto = ip[9];
    if (proto != 6) return 0;
    uint16_t total_len = ((uint16_t)ip[2] << 8) | ip[3];
    if (total_len < ihl + 20) return 0;
    const uint8_t *tcp = ip + ihl;
    uint8_t data_offset = ((tcp[12] >> 4) & 0x0F) * 4;
    if (data_offset < 20) return 0;
    if ((uint32_t)ihl + (uint32_t)data_offset > total_len) return 0;
    if (src_ip) *src_ip = ((uint32_t)ip[12] << 24) | ((uint32_t)ip[13] << 16) | ((uint32_t)ip[14] << 8) | (uint32_t)ip[15];
    if (dst_ip) *dst_ip = ((uint32_t)ip[16] << 24) | ((uint32_t)ip[17] << 16) | ((uint32_t)ip[18] << 8) | (uint32_t)ip[19];
    if (src_port) *src_port = ((uint16_t)tcp[0] << 8) | tcp[1];
    if (dst_port) *dst_port = ((uint16_t)tcp[2] << 8) | tcp[3];
    if (tcp_flags) *tcp_flags = tcp[13];
    if (payload_len) {
        uint32_t ip_payload = total_len - (uint32_t)ihl;
        *payload_len = (ip_payload > data_offset) ? (ip_payload - data_offset) : 0;
    }
    return 1;
}
