/* Mutation fuzzer for traffic_fast.c, meant to run under ASan/UBSan.
 *
 * Buffers are heap-allocated with the exact frame size, so any read past the
 * captured bytes is reported. The generator is seeded: runs are reproducible. */
#include <stdio.h>
#include <stdlib.h>

#include "traffic_fast.c"

static uint64_t state = 0x9E3779B97F4A7C15u;

static uint32_t next_random(void) {
    state ^= state << 13;
    state ^= state >> 7;
    state ^= state << 17;
    return (uint32_t)(state >> 32);
}

static const uint8_t TEMPLATE[74] = {
    2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2, 0x08, 0x00,
    0x45, 0, 0, 60, 0, 1, 0, 0, 64, 6, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
    0x30, 0x39, 0, 80, 0, 0, 0, 1, 0, 0, 0, 0, 0x60, 0x18, 4, 0, 0, 0, 0, 0,
    1, 1, 1, 0,
};

static void require(int condition, const char *message) {
    if (!condition) {
        fprintf(stderr, "invariant violated: %s\n", message);
        abort();
    }
}

int main(int argc, char **argv) {
    unsigned long iterations = argc > 1 ? strtoul(argv[1], NULL, 10) : 2000000ul;
    unsigned long parsed = 0;
    for (unsigned long i = 0; i < iterations; i++) {
        uint32_t count = 1u + next_random() % 4u;
        uint32_t lengths[4];
        uint32_t total = 0;
        for (uint32_t f = 0; f < count; f++) {
            lengths[f] = next_random() % 4u ? 74u : next_random() % 75u;
            total += lengths[f];
        }
        uint8_t *buffer = malloc(total ? total : 1u);
        uint32_t *out = malloc(count * NS_TCP_FIELDS * sizeof(*out));
        require(buffer != NULL && out != NULL, "allocation");
        uint32_t offset = 0;
        for (uint32_t f = 0; f < count; f++) {
            memcpy(buffer + offset, TEMPLATE, lengths[f]);
            for (uint32_t m = next_random() % 4u; m > 0 && lengths[f] > 0; m--)
                buffer[offset + next_random() % lengths[f]] = (uint8_t)next_random();
            offset += lengths[f];
        }
        require(ns_parse_tcp_batch(buffer, total, lengths, count, out) == count, "count");
        for (uint32_t f = 0; f < count; f++) {
            const uint32_t *row = out + f * NS_TCP_FIELDS;
            if (row[0] != NS_TCP) continue;
            parsed++;
            require(row[8] <= row[9] && row[9] + row[10] <= lengths[f], "payload bounds");
            require(row[10] <= row[11], "captured <= wire");
        }
        /* Lengths that exceed the buffer must be refused, not read. */
        lengths[count - 1] += 1u;
        require(ns_parse_tcp_batch(buffer, total, lengths, count, out) == count - 1u, "overrun");
        lengths[count - 1] -= 1u;

        uint8_t *single = malloc(lengths[0] ? lengths[0] : 1u);
        require(single != NULL, "allocation");
        memcpy(single, buffer, lengths[0]);
        uint32_t src, dst, payload;
        uint16_t src_port, dst_port;
        uint8_t flags;
        ns_parse_ipv4_tcp(single, lengths[0], &src, &dst, &src_port, &dst_port, &flags, &payload);
        free(single);
        free(out);
        free(buffer);
    }
    printf("ok: %lu iterations, %lu frames parsed as TCP\n", iterations, parsed);
    return parsed > 0 ? 0 : 1;
}
