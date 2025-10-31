/*
 * QEMU RISC-V SMMPT (Security Machine-level Memory Protection Tables)
 *
 * This provides a RISC-V Security Machine-level Memory Protection Tables interface
 */

#include "qemu/osdep.h"
#include "qemu/log.h"
#include "qapi/error.h"
#include "cpu.h"
#include "trace.h"
#include "exec/exec-all.h"
#include "exec/page-protection.h"
#include "smmpt.h"
#include "mpt_cache.h"

 /*
  * Need a entry union to complete a MPT search
  */
typedef union {
    uint64_t base;
    smmpt_non_leaf_t non_leaf;
    smmpt_non_NAPOT_leaf__t leaf;
    smmpt_NAPOT_leaf__t leaf_NAPOT;
} smmpt_entry;

static bool check_entry(smmpt_entry entry)
{
    switch (entry.non_leaf.bit_L)
    {
    #if defined(TARGET_RISCV32)
    case 0:
        if (entry.non_leaf.reserved != 0 || entry.non_leaf.bit_V == 0) {
            return false;
        }
        break;
    case 1:
        switch (entry.leaf.bit_N)
        {
        case 0:
            if (entry.leaf.reserved != 0 || entry.leaf.bit_V == 0) {
                return false;
            }
            break;
        case 1:
            if (entry.leaf_NAPOT.reserved_1 != 0 || 
                entry.leaf_NAPOT.reserved_2 != 0 || entry.leaf_NAPOT.reserved_3 != 0 || 
                entry.leaf_NAPOT.bit_V == 0 || entry.leaf_NAPOT.G != 6) {
                return false;
            }
            break;
        }
        break;
    #elif defined(TARGET_RISCV64)
    case 0:
        if (entry.non_leaf.reserved_1 != 0 || entry.non_leaf.reserved_2 != 0 || 
            entry.non_leaf.bit_V == 0) {
            return false;
        }
        break;
    case 1:
        switch (entry.leaf.bit_N)
        {
        case 0:
            if (entry.leaf.reserved_1 != 0 || entry.leaf.reserved_2 != 0 || entry.leaf.bit_V == 0) {
                return false;
            }
            break;
        case 1:
            if (entry.leaf_NAPOT.reserved_1 != 0 || entry.leaf_NAPOT.reserved_2 != 0 || 
                entry.leaf_NAPOT.reserved_3 != 0 || entry.leaf_NAPOT.bit_V == 0 || entry.leaf_NAPOT.G != 4) {
                return false;
            }
            break;
        }
        break;
    #endif
    default:
        return false;
        break;
    }
    return true;
}

bool check_mpt_permission(CPURISCVState *env, hwaddr pa,
                          target_ulong size, int required_privs,
                          int *allowed_privs, target_ulong mode)
{
    uint8_t sdid = get_field(env->mmpt, MMPT_SDID_MASK);

    int mpt_access = -1;
    if (required_privs == PAGE_READ) mpt_access = ACCESS_LOAD;
    else if (required_privs == PAGE_WRITE) mpt_access = ACCESS_STORE;
    else if (required_privs == PAGE_EXEC) mpt_access = ACCESS_FETCH;

    // check cache
    if (mpt_cache_lookup(pa, sdid, mpt_access, allowed_privs)) {
        return true;
    }

    // cache miss → fallback to MPT walk
    uint8_t size_class = SIZE_4K; // Default to 4K
    bool ok = smmpt_hart_has_privs(env, pa, size, required_privs,
                                   allowed_privs, mode, &size_class);
    
    if (size_class == SIZE_4K) size_4K_num++;
    else if (size_class == SIZE_2M) size_2M_num++;
    else if (size_class == SIZE_1G) size_1G_num++;
    
    if (ok) {
        uint8_t perms = 0;
        if (*allowed_privs & PAGE_READ)  perms |= PERM_R;
        if (*allowed_privs & PAGE_WRITE) perms |= PERM_W;
        if (*allowed_privs & PAGE_EXEC)  perms |= PERM_X;
        mpt_cache_insert(pa, sdid, perms, size_class);
    }

    return ok;
}

static int smmpt_decode_mmpt(CPURISCVState* env, int* level) {
    smmpt_mode_t mode = get_field(env->mmpt, MMPT_MODE_MASK);

    switch (mode)
    {
    case SMMPT_BARE:
        *level = -1;
        break;

#if defined(TARGET_RISCV32)
    case SMMPT_34:
        *level = 2;
        break;
#endif
        
#if defined(TARGET_RISCV64)
    case SMMPT_43:
        *level = 3;
        break;
    case SMMPT_52:
        *level = 4;
        break;
    case SMMPT_64:
        *level = 5;
        break;
#endif
    default:
        return -1;
    }
    return 0;
}

static int decode_leaf_non_NAPOT(hwaddr addr, smmpt_non_NAPOT_leaf__t entry, int* privs, int i)
{
    uint64_t mask = MPT_L1_PAGE_MASK << (i * 9);
    target_ulong offset = get_field(addr, mask);
    uint64_t field = MPT_PERM_FIELD(offset);
    *privs = get_field(entry.XWR, field);
    return 0;
}

bool smmpt_hart_has_privs(CPURISCVState* env, hwaddr addr,
                        target_ulong size, int privs,
                        int *allowed_privs, target_ulong mode,
                        uint8_t* size_class)
{
    int i_level = 0;
    int ret = 0;
    bool find = false;
    target_ulong index;
    CPUState* cs = env_cpu(env);
    MemTxResult r;

    *allowed_privs = (PAGE_READ | PAGE_WRITE | PAGE_EXEC);
    return true;

    if (mode == PRV_M || !riscv_cpu_cfg(env)->ext_smmpt) {
        *allowed_privs = (PAGE_READ | PAGE_WRITE | PAGE_EXEC);
        return true;
    }

    // Decode mmpt for smmpt level
    ret = smmpt_decode_mmpt(env, &i_level);
    if (ret < 0) {
        // No matching data
        return false;
    }

    *allowed_privs = 0;
    if (i_level == -1) {
        // SMMPT mode is BARE
        *allowed_privs = PAGE_READ | PAGE_WRITE | PAGE_EXEC;
    }

    //Get Top level MPT, and MPT is 4K-aligned.
    hwaddr mpt_ppn = (hwaddr)get_field(env->mmpt, MMPT_PPN_MASK) << PGSHIFT;

    smmpt_entry entry = {
        .base = 0,
    };
    // Find mpt leaf node
    for (;i_level > 0 && !find;i_level--) {
        index = get_field(addr, mpt_masks[i_level]);
        mpt_ppn = mpt_ppn + index * sizeof(target_long);
        entry.base = address_space_ldq(cs->as, mpt_ppn, MEMTXATTRS_UNSPECIFIED, &r);

        switch (entry.non_leaf.bit_L)
        {
        case 0:
            if (r || check_entry(entry) == false) {
                return false;
            }
            mpt_ppn = entry.non_leaf.ppn << PGSHIFT;
            break;
        case 1:
            find = true;
            switch (entry.leaf.bit_N)
            {
            case 0:
                if (r || check_entry(entry) == false) {
                    return false;
                }
                // decode leaf_non_NAPOT
                ret = decode_leaf_non_NAPOT(addr, entry.leaf, allowed_privs, i_level-1);
                break;
            case 1:
                if (r || check_entry(entry) == false) {
                    return false;
                }
                // decode leaf_NAPOT
                *allowed_privs=entry.leaf_NAPOT.XWR;
                if (size_class) {
                    // Decode size class from G field
                    switch (entry.leaf_NAPOT.G) {
                    #if defined(TARGET_RISCV32)
                    case 6:
                        *size_class = SIZE_4M;
                        break;
                    #else
                    case 4:
                        if (i_level == 2)
                            *size_class = SIZE_1G;
                        else if (i_level == 1)
                            *size_class = SIZE_2M;
                        break;
                    #endif
                    default:
                        *size_class = SIZE_4K;
                    }
                }
                break;
            }
            break;
        default:
            break;
        }
    }

    return (privs & *allowed_privs) == privs;

}