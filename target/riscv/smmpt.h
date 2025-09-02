/*
 * QEMU RISC-V SMMPT (Security Machine-level Memory Protection Tables)
 *
 * This provides a RISC-V Security Machine-level Memory Protection Tables interface
 */

#ifndef RISCV_SMMPT_H
#define RISCV_SMMPT_H

#include "cpu.h"

/*
 * The definition of the SMMPT mode and MMPT CSR MASK is removed to cpu_bits.h line 539.
 */

/*
 * MPT MASK and SHIFT
 * This will help find the right index in different MPT level.
 */
#if defined(TARGET_RISCV32)
#define MPT_L2_MASK             (0x1FFULL << 25)
#define MPT_L1_MASK             (0x3FF << 15)
#define MPT_L1_PAGE_MASK        (0x7 << 12)
#else
#define MPT_L5_MASK             (0xFFFULL << 52)
#define MPT_L4_MASK             (0x1FFULL << 43)
#define MPT_L3_MASK             (0x1FFULL << 34)
#define MPT_L2_MASK             (0x1FFULL << 25)
#define MPT_L1_MASK             (0x1FF << 16)
#define MPT_L1_PAGE_MASK        (0xF << 12)
#endif

static const unsigned long long mpt_masks[] = {
        MPT_L1_PAGE_MASK,
        MPT_L1_MASK,
        MPT_L2_MASK,
        #if defined(TARGET_RISCV64)
        MPT_L3_MASK,
        MPT_L4_MASK,
        MPT_L5_MASK
        #endif
};

#define MPT_PERMS_MASK  (0b111ULL)
#define MPT_PERMS_BITS  (3)

#define MPT_PERM_FIELD(idx) \
    MPT_PERMS_MASK << (MPT_PERMS_BITS * (idx))

#define MPT_PERM_MASK               0b0111
#define MPT_PERM_DISALLOW           0b0000
#define MPT_PERM_ALLOW_R            0b0001
#define MPT_PERM_ALLOW_RW           0b0011
#define MPT_PERM_ALLOW_X            0b0100
#define MPT_PERM_ALLOW_RX           0b0101
#define MPT_PERM_ALLOW_RWX          0b0111

#if defined(TARGET_RISCV32)
typedef struct {
    uint64_t bit_V      : 1;
    uint64_t bit_L      : 1;
    uint64_t reserved   : 8;
    uint64_t ppn        : 22;
} smmpt_non_leaf_t;
typedef struct {
    uint64_t bit_V      : 1;
    uint64_t bit_L      : 1;
    uint64_t bit_N      : 1;
    uint64_t reserved   : 5;
    uint64_t XWR        : 24;
} smmpt_non_NAPOT_leaf__t;
typedef struct {
    uint64_t bit_V      : 1;
    uint64_t bit_L      : 1;
    uint64_t bit_N      : 1;
    uint64_t reserved_1 : 5;
    uint64_t XWR        : 3;
    uint64_t reserved_2 : 1;
    uint64_t G          : 4;
    uint64_t reserved_3 : 16;
} smmpt_NAPOT_leaf__t;
#else
typedef struct {
    uint64_t bit_V      : 1;
    uint64_t bit_L      : 1;
    uint64_t reserved_1 : 8;
    uint64_t ppn        : 44;
    uint64_t reserved_2 : 10;
} smmpt_non_leaf_t;
typedef struct {
    uint64_t bit_V      : 1;
    uint64_t bit_L      : 1;
    uint64_t bit_N      : 1;
    uint64_t reserved_1 : 5;
    uint64_t XWR        : 48;
    uint64_t reserved_2 : 8;
} smmpt_non_NAPOT_leaf__t;
typedef struct {
    uint64_t bit_V      : 1;
    uint64_t bit_L      : 1;
    uint64_t bit_N      : 1;
    uint64_t reserved_1 : 5;
    uint64_t XWR        : 3;
    uint64_t reserved_2 : 1;
    uint64_t G          : 4;
    uint64_t reserved_3 : 48;
} smmpt_NAPOT_leaf__t;
#endif

bool smmpt_hart_has_privs(CPURISCVState* env, hwaddr addr,
                          target_ulong size, int privs,
                          int *allowed_privs, target_ulong mode,
                          u_int8_t* size_class);

bool check_mpt_permission(CPURISCVState *env, hwaddr pa,
                          target_ulong size, int required_privs,
                          int *allowed_privs, target_ulong mode);

#endif