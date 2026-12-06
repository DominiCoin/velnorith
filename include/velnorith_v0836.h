#ifndef VELNORITH_V0836_H
#define VELNORITH_V0836_H
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif
/* All functions are LAB-only; no active consensus or chain-specific powLimit. */
int velnorith_v0836_pack(int32_t version, const uint8_t prev[32],
                         const uint8_t merkle[32], uint32_t timestamp,
                         uint32_t bits, uint32_t nonce, uint8_t out[80]);
int velnorith_v0836_hash80(const uint8_t header[80], uint32_t memory_mib,
                           uint8_t out[32]);
/* Strict canonical compact encoding in this lab; NOT fork consensus policy. */
int velnorith_v0836_target(uint32_t bits, uint8_t target_le[32]);
/* Output byte order interpreted as little-endian integer in this lab. */
int velnorith_v0836_compare(const uint8_t digest_le[32],
                            const uint8_t target_le[32]);
int velnorith_v0836_verify(const uint8_t header[80], uint32_t memory_mib);
#ifdef __cplusplus
}
#endif

#endif
