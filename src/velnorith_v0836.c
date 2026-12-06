#include "velnorith_v0836.h"
#include "velnorith_v0835.h"
#include <string.h>

static void write32le(uint8_t *dst, uint32_t v)
{
    for (unsigned j = 0; j < 4; ++j) dst[j] = (uint8_t)(v >> (8U * j));
}
static uint32_t read32le(const uint8_t *src)
{
    return (uint32_t)src[0] | ((uint32_t)src[1] << 8) |
           ((uint32_t)src[2] << 16) | ((uint32_t)src[3] << 24);
}
int velnorith_v0836_pack(int32_t version, const uint8_t prev[32],
                         const uint8_t merkle[32], uint32_t timestamp,
                         uint32_t bits, uint32_t nonce, uint8_t out[80])
{
    if (!prev || !merkle || !out) return -1;
    write32le(out, (uint32_t)version);
    memcpy(out + 4, prev, 32);
    memcpy(out + 36, merkle, 32);
    write32le(out + 68, timestamp);
    write32le(out + 72, bits);
    write32le(out + 76, nonce);
    return 0;
}
int velnorith_v0836_hash80(const uint8_t header[80],
                           uint32_t memory_mib, uint8_t out[32])
{
    if (!header || !out || (memory_mib != 8 && memory_mib != 16)) return -1;
    return velnorith_v0835_hash(header, 80, memory_mib, out);
}

/* Encode a little-endian 256-bit unsigned target to canonical compact form. */
static uint32_t compact_canonical(const uint8_t t[32])
{
    int top = 31;
    while (top >= 0 && t[top] == 0) --top;
    if (top < 0) return 0;
    unsigned sz = (unsigned)top + 1U;
    uint32_t m;
    if (sz <= 3U) {
        uint32_t x = (uint32_t)t[0] |
                     ((uint32_t)t[1] << 8) |
                     ((uint32_t)t[2] << 16);
        m = x << (8U * (3U - sz));
    } else {
        m = (uint32_t)t[sz - 3U] |
            ((uint32_t)t[sz - 2U] << 8) |
            ((uint32_t)t[sz - 1U] << 16);
    }
    if (m & 0x00800000U) {
        m >>= 8;
        ++sz;
    }
    return (sz << 24) | (m & 0x007fffffU);
}
int velnorith_v0836_target(uint32_t bits, uint8_t target_le[32])
{
    if (!target_le) return -1;
    memset(target_le, 0, 32);
    unsigned exp = bits >> 24;
    uint32_t m = bits & 0x007fffffU;
    if (!exp || exp > 34U || !m || (bits & 0x00800000U)) return -2;
    if (exp <= 3U) {
        m >>= 8U * (3U - exp);
        for (unsigned j = 0; j < 4; ++j) target_le[j] = (uint8_t)(m >> (8U * j));
    } else {
        for (unsigned j = 0; j < 3; ++j) {
            unsigned i = exp - 3U + j;
            uint8_t b = (uint8_t)(m >> (8U * j));
            if (i >= 32U) {
                if (b) return -2;
            } else {
                target_le[i] = b;
            }
        }
    }
    /* Local strictness: require canonical compact encoding and nonzero target. */
    if (compact_canonical(target_le) != bits) return -2;
    return 0;
}
int velnorith_v0836_compare(const uint8_t digest_le[32],
                            const uint8_t target_le[32])
{
    if (!digest_le || !target_le) return -1;
    for (int i = 31; i >= 0; --i) {
        if (digest_le[i] < target_le[i]) return 1;
        if (digest_le[i] > target_le[i]) return 0;
    }
    return 1;
}
int velnorith_v0836_verify(const uint8_t header[80], uint32_t memory_mib)
{
    if (!header) return -1;
    uint8_t target[32], hash[32];
    if (velnorith_v0836_target(read32le(header + 72), target)) return -2;
    if (velnorith_v0836_hash80(header, memory_mib, hash)) return -3;
    return velnorith_v0836_compare(hash, target);
}
