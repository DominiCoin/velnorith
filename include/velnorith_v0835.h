#ifndef VELNORITH_V0835_H
#define VELNORITH_V0835_H
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif
/* Experimental candidate API, NOT a finalized consensus algorithm. */
/* Returns 0 on success; negative code on invalid input or calculation failure. */
int velnorith_v0835_hash(const uint8_t *input, size_t length,
                         uint32_t mem_mib, uint8_t out[32]);
#ifdef __cplusplus
}
#endif

#endif
