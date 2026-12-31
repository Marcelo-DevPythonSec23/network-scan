#include <stddef.h>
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

/* ABI of ns_parse_tcp_batch. Bump it whenever NS_TCP_FIELDS or their meaning
 * changes: the Python loader refuses a library with another version. */
#define NS_ABI_VERSION 2u
#define NS_TCP_FIELDS 12u

enum { NS_FALLBACK = 0, NS_TCP = 1, NS_NOT_TCP = 2 };

EXPORT uint32_t ns_abi_version(void) { return NS_ABI_VERSION; }

static uint32_t be16(const uint8_t *p) { return ((uint32_t)p[0] << 8) | p[1]; }

static uint32_t be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

/* Parses one Ethernet frame. Anything that is not a plain, well-formed,
 * unfragmented Ethernet/IPv4/TCP packet returns NS_FALLBACK, so the Python
 * parser stays the single authority on uncommon and malformed input. */
static uint32_t parse_tcp(const uint8_t *data, uint32_t len, uint32_t *out) {
    if (len < 14u + 20u) return NS_FALLBACK;
    if (be16(data + 12) != 0x0800u) return NS_FALLBACK;
    const uint8_t *ip = data + 14;
    uint32_t available = len - 14u;
    uint32_t ihl = (uint32_t)(ip[0] & 0x0Fu) * 4u;
    uint32_t total = be16(ip + 2);
    if ((ip[0] >> 4) != 4u || ihl < 20u || available < ihl || total < ihl) return NS_FALLBACK;
    if (ip[9] != 6u) return NS_NOT_TCP;
    if (be16(ip + 6) & 0x3FFFu) return NS_FALLBACK;
    uint32_t captured = (total < available ? total : available) - ihl;
    if (captured < 20u) return NS_FALLBACK;
    const uint8_t *tcp = ip + ihl;
    uint32_t header = (uint32_t)(tcp[12] >> 4) * 4u;
    if (header < 20u || header > captured) return NS_FALLBACK;
    out[1] = be32(ip + 12);
    out[2] = be32(ip + 16);
    out[3] = be32(tcp);              /* src_port << 16 | dst_port */
    out[4] = be32(tcp + 4);          /* seq */
    out[5] = be32(tcp + 8);          /* ack */
    out[6] = tcp[13];                /* flags */
    out[7] = be16(tcp + 14);         /* window */
    out[8] = 14u + ihl + 20u;        /* options offset in the frame */
    out[9] = 14u + ihl + header;     /* payload offset in the frame */
    out[10] = captured - header;     /* payload bytes captured */
    out[11] = total - ihl - header;  /* payload bytes on the wire */
    return NS_TCP;
}

/* Parses `count` frames stored back to back in `buffer`.
 *
 * Ownership: every pointer belongs to the caller; nothing is retained after
 * return. `out` must hold count * NS_TCP_FIELDS values. The function has no
 * global state, so concurrent calls on distinct buffers are safe.
 * Returns the number of frames processed, which is below `count` only when the
 * lengths do not fit in `buffer_len`. */
EXPORT uint32_t ns_parse_tcp_batch(const uint8_t *buffer, uint64_t buffer_len,
                                   const uint32_t *lengths, uint32_t count,
                                   uint32_t *out) {
    if (!buffer || !lengths || !out) return 0;
    uint64_t offset = 0;
    for (uint32_t i = 0; i < count; i++) {
        uint32_t len = lengths[i];
        uint32_t *row = out + (size_t)i * NS_TCP_FIELDS;
        if (len > buffer_len - offset) return i;
        memset(row, 0, NS_TCP_FIELDS * sizeof(*row));
        row[0] = parse_tcp(buffer + offset, len, row);
        offset += len;
    }
    return count;
}
