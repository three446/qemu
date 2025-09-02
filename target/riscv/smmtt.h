/*
 * QEMU RISC-V SMMTT (Security Manage Memory Tracking Table)
 *
 * This provides a RISC-V Security Manage Memory Tracking Table interface
 */

#ifndef RISCV_SMMTT_H
#define RISCV_SMMTT_H

#include "cpu.h"

/*
 * The definition of the SMMTT mode and MMPT CSR MASK is removed to cpu_bits.h line 539.
 */

/*
 * MTT MASK and SHIFT
 * This will help find the right index in different MTT level.
 */
#if defined(TARGET_RISCV32)
#define MTT_L2_MASK             (0x1FFULL << 25)
#define MTT_L1_MASK             (0x3FF << 15)
#define MTT_L1_PAGE_MASK        (0x7 << 12)
#else
#define MTT_L5_MASK             (0xFFFULL << 52)
#define MTT_L4_MASK             (0x1FFULL << 43)
#define MTT_L3_MASK             (0x1FFULL << 34)
#define MTT_L2_MASK             (0x1FFULL << 25)
#define MTT_L1_MASK             (0x1FF << 16)
#define MTT_L1_PAGE_MASK        (0xF << 12)
#endif

static const unsigned long long mtt_masks[] = {
        MTT_L1_PAGE_MASK,
        MTT_L1_MASK,
        MTT_L2_MASK,
        #if defined(TARGET_RISCV64)
        MTT_L3_MASK,
        MTT_L4_MASK,
        MTT_L5_MASK
        #endif
};

#define MTT_PERMS_MASK  (0b111ULL)
#define MTT_PERMS_BITS  (3)

#define MTT_PERM_FIELD(idx) \
    MTT_PERMS_MASK << (MTT_PERMS_BITS * (idx))

#define MTT_PERM_MASK               0b0111
#define MTT_PERM_DISALLOW           0b0000
#define MTT_PERM_ALLOW_R            0b0001
#define MTT_PERM_ALLOW_RW           0b0011
#define MTT_PERM_ALLOW_X            0b0100
#define MTT_PERM_ALLOW_RX           0b0101
#define MTT_PERM_ALLOW_RWX          0b0111

#if defined(TARGET_RISCV32)
typedef struct {
    uint64_t bit_V      : 1;
    uint64_t bit_L      : 1;
    uint64_t reserved   : 8;
    uint64_t ppn        : 22;
} smmtt_non_leaf_t;
typedef struct {
    uint64_t bit_V      : 1;
    uint64_t bit_L      : 1;
    uint64_t bit_N      : 1;
    uint64_t reserved   : 5;
    uint64_t XWR        : 24;
} smmtt_non_NAPOT_leaf__t;
typedef struct {
    uint64_t bit_V      : 1;
    uint64_t bit_L      : 1;
    uint64_t bit_N      : 1;
    uint64_t reserved_1 : 5;
    uint64_t XWR        : 3;
    uint64_t reserved_2 : 1;
    uint64_t G          : 4;
    uint64_t reserved_3 : 16;
} smmtt_NAPOT_leaf__t;
#else
typedef struct {
    uint64_t bit_V      : 1;
    uint64_t bit_L      : 1;
    uint64_t reserved_1 : 8;
    uint64_t ppn        : 44;
    uint64_t reserved_2 : 10;
} smmtt_non_leaf_t;
typedef struct {
    uint64_t bit_V      : 1;
    uint64_t bit_L      : 1;
    uint64_t bit_N      : 1;
    uint64_t reserved_1 : 5;
    uint64_t XWR        : 48;
    uint64_t reserved_2 : 8;
} smmtt_non_NAPOT_leaf__t;
typedef struct {
    uint64_t bit_V      : 1;
    uint64_t bit_L      : 1;
    uint64_t bit_N      : 1;
    uint64_t reserved_1 : 5;
    uint64_t XWR        : 3;
    uint64_t reserved_2 : 1;
    uint64_t G          : 4;
    uint64_t reserved_3 : 48;
} smmtt_NAPOT_leaf__t;
#endif

bool smmtt_hart_has_privs(CPURISCVState* env, hwaddr addr,
                          target_ulong size, int privs,
                          int *allowed_privs, target_ulong mode,
                          u_int8_t* size_class);

bool check_mtt_permission(CPURISCVState *env, hwaddr pa,
                          target_ulong size, int required_privs,
                          int *allowed_privs, target_ulong mode);

#endif