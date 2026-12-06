#include "velnorith_v0835.h"
#include <openssl/evp.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>

/* Symbols from the unchanged, validated V0.8.22 laboratory library. */
extern int argon2d_hash_raw(uint32_t, uint32_t, uint32_t,
                            const void *, size_t,
                            const void *, size_t,
                            void *, size_t);
extern void velnorith_v082_reset(void);
extern int velnorith_v0813_set_target(unsigned int);
extern void velnorith_v0820_set_mask(uint64_t);
extern size_t velnorith_v082_get(void *, size_t,
                                unsigned int *, unsigned int *);

static int derive_sha256(const char *tag,
                         const uint8_t *data, size_t len,
                         uint8_t digest[32])
{
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    unsigned int n = 0;
    uint8_t size_le[8];
    uint64_t ulen = (uint64_t)len;
    if (!ctx) return 0;
    for (unsigned int i = 0; i < 8; ++i)
        size_le[i] = (uint8_t)(ulen >> (8 * i));
    int ok = EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) == 1
          && EVP_DigestUpdate(ctx, tag, strlen(tag)) == 1
          && EVP_DigestUpdate(ctx, size_le, sizeof(size_le)) == 1
          && (!len || EVP_DigestUpdate(ctx, data, len) == 1)
          && EVP_DigestFinal_ex(ctx, digest, &n) == 1
          && n == 32;
    EVP_MD_CTX_free(ctx);
    return ok;
}

int velnorith_v0835_hash(const uint8_t *input, size_t length,
                         uint32_t mem_mib, uint8_t out[32])
{
    uint8_t password[32], salt_digest[32];
    uint8_t raw[32], vm[32];
    unsigned int writes = 0, reads = 0;
    static const char final_domain[] = "VELNORITH-POW-EXPERIMENT-V0822";
    uint8_t combined[sizeof(final_domain) - 1 + 64];
    unsigned int outlen = 0;

    if (!out || (!input && length) || length > 4096 ||
        (mem_mib != 8 && mem_mib != 16)) return -1;

    if (!derive_sha256("VELNORITH-V0835-INPUT", input, length, password)
        || !derive_sha256("VELNORITH-V0835-SALT", input, length,
                          salt_digest)) return -2;

    /* Reset and VM state are thread-local in the laboratory library. */
    velnorith_v082_reset();
    if (velnorith_v0813_set_target(0) != 1) return -3;
    velnorith_v0820_set_mask(0);

    if (argon2d_hash_raw(1, mem_mib * 1024U, 1,
                         password, 32, salt_digest, 16,
                         raw, sizeof(raw)) != 0) return -4;

    if (velnorith_v082_get(vm, sizeof(vm), &writes, &reads)
        != (size_t)mem_mib * 1024U * 1024U) return -5;
    if (writes || reads) return -6;

    memcpy(combined, final_domain, sizeof(final_domain) - 1);
    memcpy(combined + sizeof(final_domain) - 1, raw, 32);
    memcpy(combined + sizeof(final_domain) - 1 + 32, vm, 32);
    if (EVP_Digest(combined, sizeof(combined), out, &outlen,
                   EVP_sha256(), NULL) != 1 || outlen != 32) return -7;
    return 0;
}
