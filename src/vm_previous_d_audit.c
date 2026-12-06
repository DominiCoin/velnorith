#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/sha.h>

#define PROGRAM_SIZE 256
#define ROUNDS 4

typedef struct {
    uint8_t op, dst, src, aux;
    uint64_t imm;
} Instruction;


static __thread unsigned char vm_hash[32];
static __thread size_t memory_size;
static __thread unsigned int calls;
static __thread unsigned int writes;
static __thread unsigned int read_after_write;
static __thread unsigned int vm_memory_reads;
static __thread unsigned int audit_target;
static __thread unsigned int audit_bit;
static __thread uint64_t audit_mask;

static __thread uint64_t audit_states[1024][9];
static __thread unsigned int audit_dst[1024];
static __thread unsigned int audit_src[1024];
static __thread unsigned char audit_opcodes[1024];
static __thread unsigned int audit_perturbations;
static __thread uint32_t audit_addresses[1088];

static uint64_t load64(const unsigned char *p) {
    uint64_t x = 0;
    unsigned i;
    for (i = 0; i < 8; ++i)
        x |= ((uint64_t)p[i]) << (8U * i);
    return x;
}

static void store64(unsigned char *p, uint64_t x) {
    unsigned i;
    for (i = 0; i < 8; ++i)
        p[i] = (unsigned char)(x >> (8U * i));
}

static uint64_t rotl(uint64_t x, unsigned n) {
    n &= 63U;
    return n ? (x << n) | (x >> (64U - n)) : x;
}

static uint64_t rotr(uint64_t x, unsigned n) {
    n &= 63U;
    return n ? (x >> n) | (x << (64U - n)) : x;
}

static uint64_t mul_hi(uint64_t a, uint64_t b) {
    return (uint64_t)(((__uint128_t)a * b) >> 64);
}

static int blake2s(
    const unsigned char *data,
    size_t length,
    unsigned char out[32]
) {
    unsigned int result_length = 0;
    return EVP_Digest(
        data, length, out, &result_length,
        EVP_blake2s256(), NULL
    ) == 1 && result_length == 32;
}


static uint64_t velnorith_v0813_read(
    const unsigned char *memory,
    size_t index
) {
    unsigned int ordinal = ++vm_memory_reads;
    uint64_t value = load64(memory + index);

    if (ordinal <= 1088U)
        audit_addresses[ordinal - 1U] =
            (uint32_t)(index / 8U);

    if (ordinal == audit_target) {
        value ^= audit_mask;
        audit_perturbations++;
    }

    return value;
}

void velnorith_v0712_observe(
    const unsigned char *memory,
    size_t bytes
) {
    unsigned char input[3200];
    unsigned char seed[32];
    unsigned char stream[32];
    unsigned char payload[640];
    uint64_t r[8];
    Instruction program[PROGRAM_SIZE];
    uint64_t chain;
    size_t used = 0;
    size_t index;
    unsigned i, round, pc;
    static const unsigned char domain[] =
        "VELNORITH-V0812-MEMORY-SEED";

    calls++;
    vm_memory_reads = 0;
    audit_perturbations = 0;
    memory_size = 0;
    writes = 0;
    read_after_write = 0;
    memset(vm_hash, 0, sizeof(vm_hash));

    if (!memory || bytes < 8192 ||
        (bytes & (bytes - 1)) != 0 ||
        bytes > 16U * 1024U * 1024U)
        return;

    /* Semilla basada en tres bloques Argon2d. */
    memcpy(input + used, domain, sizeof(domain) - 1);
    used += sizeof(domain) - 1;

    store64(input + used, (uint64_t)bytes);
    used += 8;

    memcpy(input + used, memory, 1024);
    used += 1024;

    memcpy(input + used, memory + bytes / 2, 1024);
    used += 1024;

    memcpy(input + used, memory + bytes - 1024, 1024);
    used += 1024;

    if (!SHA256(input, used, seed))
        return;

    /* Registros originales: seed + BLAKE2s(seed || regs). */
    {
        unsigned char buffer[36];
        memcpy(buffer, seed, 32);
        memcpy(buffer + 32, "regs", 4);

        if (!blake2s(buffer, sizeof(buffer), stream))
            return;

        for (i = 0; i < 4; ++i) {
            r[i] = load64(seed + i * 8);
            r[i + 4] = load64(stream + i * 8);
        }
    }

    /* Programa original: BLAKE2s(seed || program || LE64(counter)). */
    for (i = 0; i < PROGRAM_SIZE; i += 2) {
        unsigned char buffer[47];
        memcpy(buffer, seed, 32);
        memcpy(buffer + 32, "program", 7);
        store64(buffer + 39, i / 2);

        if (!blake2s(buffer, sizeof(buffer), stream))
            return;

        for (unsigned j = 0; j < 2; ++j) {
            const unsigned char *p = stream + j * 16;
            Instruction *ins = &program[i + j];

            ins->op = p[0] % 10;
            ins->dst = p[1] & 7;
            ins->src = p[2] & 7;
            ins->aux = p[3];
            ins->imm = load64(p + 8);
        }
    }

    chain = load64(seed)
          ^ rotl(load64(seed + 8), 17U);

    /* Diez opcodes: opcode 8 redisenado sin escrituras. */
    for (round = 0; round < ROUNDS; ++round) {
        for (pc = 0; pc < PROGRAM_SIZE; ++pc) {
            Instruction ins = program[pc];
            uint64_t *d = &r[ins.dst];
            uint64_t s = r[ins.src];

            index = (size_t)(
                (*d ^ s ^ ins.imm ^ pc ^ round ^ chain)
                & (bytes - 8)
            ) & ~(size_t)7;

            uint64_t m =
                velnorith_v0813_read(memory, index);

            audit_opcodes[vm_memory_reads - 1U] = ins.op;

            const uint64_t previous_d = *d;
            switch (ins.op) {
                case 0: *d += s + ins.imm; break;
                case 1: *d -= s ^ ins.imm; break;
                case 2: *d ^= s + m; break;
                case 3: *d *= (s | 1U); break;
                case 4:
                    *d ^= mul_hi(*d ^ ins.imm, s | 1U);
                    break;
                case 5: *d = rotl(*d ^ m, ins.aux); break;
                case 6: *d = rotr(*d + s, ins.aux); break;
                case 7: *d = m ^ rotl(s, ins.aux); break;
                case 8:
                    *d = rotl(
                        (*d ^ m) + (s ^ ins.imm),
                        ins.aux
                    ) ^ mul_hi(
                        m | UINT64_C(1),
                        s | UINT64_C(1)
                    );
                    break;
                case 9:
                    *d = rotl(*d + m, (unsigned)s)
                       ^ mul_hi(s, ins.imm | 1U);
                    break;
                default: return;
            }

            chain = rotl(
                chain ^ rotl(m, 29U) ^ previous_d ^ s ^ ins.imm
                ^ ((uint64_t)pc << 32U)
                ^ (uint64_t)round,
                (unsigned)ins.aux + 17U
            ) + UINT64_C(0x9e3779b97f4a7c15);

            r[(ins.dst + 1U) & 7U] ^=
                rotl(
                    *d + m + pc + chain,
                    round + ins.aux
                );

            {
                size_t ordinal = round * PROGRAM_SIZE + pc;

                for (unsigned j = 0; j < 8U; ++j)
                    audit_states[ordinal][j] = r[j];

                audit_states[ordinal][8] = chain;
                audit_dst[ordinal] = ins.dst;
                audit_src[ordinal] = ins.src;
            }
        }
    }

    /* Finalización: registros y 64 lecturas del estado virtual. */
    used = 0;
    {
        static const unsigned char vm_domain[] =
            "VELNORITH-V0812-VM";
        memcpy(payload, vm_domain, sizeof(vm_domain) - 1);
        used = sizeof(vm_domain) - 1;
    }

    for (i = 0; i < 8; ++i) {
        store64(payload + used, r[i]);
        used += 8;
    }

    uint64_t cursor = r[0] ^ r[3] ^ r[7] ^ chain;

    for (i = 0; i < 64; ++i) {
        cursor = rotl(
            cursor + r[i & 7U] + i * 8U, 17
        );

        index = (size_t)(
            cursor & (bytes - 8)
        ) & ~(size_t)7;

        store64(
            payload + used,
            velnorith_v0813_read(memory, index)
        );
        used += 8;
    }

    if (!SHA256(payload, used, vm_hash))
        return;

    memory_size = bytes;
}

void velnorith_v082_reset(void) {
    memset(vm_hash, 0, sizeof(vm_hash));
    memory_size = 0;
    calls = 0;
    writes = 0;
    read_after_write = 0;
}

size_t velnorith_v082_get(
    unsigned char *output,
    size_t length,
    unsigned int *write_count,
    unsigned int *raw_count
) {
    if (!output || length != 32 ||
        memory_size == 0 || calls != 1)
        return 0;

    memcpy(output, vm_hash, 32);

    if (write_count)
        *write_count = writes;

    if (raw_count)
        *raw_count = read_after_write;

    return memory_size;
}

unsigned int velnorith_v0812_reads(void) {
    return vm_memory_reads;
}

int velnorith_v0813_set_target(unsigned int target) {
    if (target > 1088U)
        return 0;

    audit_target = target;
    return 1;
}

size_t velnorith_v0813_get_trace(
    uint32_t *output,
    size_t capacity,
    unsigned int *perturbations
) {
    if (!output || capacity != 1088U ||
        vm_memory_reads != 1088U)
        return 0;

    memcpy(
        output,
        audit_addresses,
        sizeof(audit_addresses)
    );

    if (perturbations)
        *perturbations = audit_perturbations;

    return vm_memory_reads;
}

int velnorith_v0814_set_bit(unsigned int bit) {
    if (bit >= 64U)
        return 0;

    audit_bit = bit;
    return 1;
}

unsigned int velnorith_v0814_get_opcode(
    unsigned int ordinal
) {
    if (ordinal < 1U || ordinal > 1024U ||
        vm_memory_reads != 1088U)
        return 255U;

    return audit_opcodes[ordinal - 1U];
}

size_t velnorith_v0815_get_states(
    uint64_t *output,
    size_t capacity
) {
    if (!output || capacity != 1024U * 9U ||
        vm_memory_reads != 1088U ||
        memory_size == 0 || calls != 1)
        return 0;

    memcpy(output, audit_states, sizeof(audit_states));
    return 1024U;
}

int velnorith_v0815_get_registers(
    unsigned int ordinal,
    unsigned int *dst,
    unsigned int *src
) {
    if (ordinal < 1U || ordinal > 1024U ||
        vm_memory_reads != 1088U ||
        !dst || !src)
        return 0;

    *dst = audit_dst[ordinal - 1U];
    *src = audit_src[ordinal - 1U];
    return 1;
}

void velnorith_v0820_set_mask(uint64_t mask) {
    audit_mask = mask;
}
