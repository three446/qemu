/*
 * QEMU RISC-V SMMPT (Security Machine-level Memory Protection Tables) cache
 *
 * This provides a cache to accelerate lookup of the MPT table.
 */

#include "mpt_cache.h"
#include <stdio.h>
#include <string.h>

MPTCacheEntry mpt_cache[MPT_SET_COUNT][MPT_WAYS];
uint64_t mpt_lru_tick = 0;

uint64_t mpt_hits = 0;
uint64_t mpt_misses = 0;
uint64_t last_used_page_size = MAX_SIZE;
uint64_t size_4K_num = 0, size_2M_num = 0, size_1G_num = 0;
const uint64_t page_size_mask[page_size_mask_num] = page_size_mask_seq;

static inline int mpt_hash_index(uint64_t tag) {
    uint64_t hash_val = (tag >> 12) ^ (tag >> 22) ^ (tag >> 32);
    return hash_val % MPT_SET_COUNT;
}

void mpt_cache_init(void) {
    memset(mpt_cache, 0, sizeof(mpt_cache));
    mpt_lru_tick = 0;
    mpt_hits = 0;
    mpt_misses = 0;
    size_4K_num = 0;
    size_2M_num = 0;
    size_1G_num = 0;
    last_used_page_size = MAX_SIZE;
}

bool mpt_cache_lookup(uint64_t pa, uint8_t sdid, uint8_t access_type, int *allowed_privs)
{
    /* Check last used page size first */
    uint64_t pa_page = pa & (~(page_size_mask[last_used_page_size]));
    uint64_t tag = mpt_make_tag(pa_page, last_used_page_size);
    int set = mpt_hash_index(tag);

    for (int i = 0; i < MPT_WAYS; i++) {
        MPTCacheEntry entry = mpt_cache[set][i];

        if (mpt_is_valid(entry) && mpt_extract_tag(entry) == tag 
            && mpt_extract_size_class(entry) == last_used_page_size) {
            uint8_t perms = mpt_extract_perms(entry);

            if ((access_type == ACCESS_LOAD  && (perms & PERM_R)) ||
                (access_type == ACCESS_STORE && (perms & PERM_W)) ||
                (access_type == ACCESS_FETCH && (perms & PERM_X))) {
                mpt_cache[set][i] = (entry & ~(MPT_CACHE_LRU_MASK << MPT_CACHE_LRU_SHIFT)) |
                ((mpt_lru_tick++ & MPT_CACHE_LRU_MASK)<< MPT_CACHE_LRU_SHIFT);

                mpt_hits++;
                *allowed_privs = perms;
                return true;
            }

            mpt_misses++;
        }
    }
    /* Check other page sizes */
    for (int size_class = MAX_SIZE; size_class >= 0; size_class--) {
        if (size_class == last_used_page_size) {
            continue; 
        }
        pa_page = pa & (~(page_size_mask[size_class]));
        tag = mpt_make_tag(pa_page, size_class);
        set = mpt_hash_index(tag);

        for (int i = 0; i < MPT_WAYS; i++) {
            MPTCacheEntry entry = mpt_cache[set][i];

            if (mpt_is_valid(entry) && mpt_extract_tag(entry) == tag 
                && mpt_extract_size_class(entry) == size_class) {
                uint8_t perms = mpt_extract_perms(entry);

                if ((access_type == ACCESS_LOAD  && (perms & PERM_R)) ||
                    (access_type == ACCESS_STORE && (perms & PERM_W)) ||
                    (access_type == ACCESS_FETCH && (perms & PERM_X))) {
                    mpt_cache[set][i] = (entry & ~(MPT_CACHE_LRU_MASK << MPT_CACHE_LRU_SHIFT)) |
                    ((mpt_lru_tick++ & MPT_CACHE_LRU_MASK) << MPT_CACHE_LRU_SHIFT);

                    mpt_hits++;
                    *allowed_privs = perms;
                    last_used_page_size = size_class;
                    return true;
                }

                mpt_misses++;
                return false;
            }
        }
    }

    mpt_misses++;
    return false;
}

void mpt_cache_insert(uint64_t pa, uint8_t sdid, uint8_t perms, uint8_t size_class)
{
    MPTCacheEntry entry;
    uint64_t pa_page = pa & (~(page_size_mask[size_class]));
    uint64_t tag = mpt_make_tag(pa_page, size_class);
    int set = mpt_hash_index(tag);

    int victim = -1;
    uint64_t oldest = (uint64_t)-1;

    for (int i = 0; i < MPT_WAYS; i++) {
        entry = mpt_cache[set][i];

        if (mpt_is_valid(entry) && mpt_extract_tag(entry) == tag) {
            /* Merge permissions if already exists */
            uint8_t old_perms = mpt_extract_perms(entry);
            uint64_t new_entry = mpt_make_entry(tag, old_perms | perms, ++mpt_lru_tick, size_class);
            mpt_cache[set][i] = new_entry;
            return;
        }
    }

    for (int i = 0; i < MPT_WAYS; i++) {
        entry = mpt_cache[set][i];

        /* Find victim: invalid or oldest */
        uint64_t lru = (entry >> MPT_CACHE_LRU_SHIFT) & MPT_CACHE_LRU_MASK;
        if (!mpt_is_valid(entry)) {
            victim = i;
            break;
        }
        if (lru < oldest) {
            oldest = lru;
            victim = i;
        }
    }

    /* Find victim: invalid or oldest */
    mpt_cache[set][victim] = mpt_make_entry(tag, perms, ++mpt_lru_tick, size_class);
}

void mpt_cache_flush(void)
{
    for (int i = 0; i < MPT_SET_COUNT; ++i) {
        for (int j = 0; j < MPT_WAYS; ++j) {
            mpt_cache[i][j] = 0;
        }
    }
}

// void mpt_cache_invalidate(uint64_t pa_page, uint8_t sdid)
// {
//     uint64_t tag = mpt_make_tag(pa_page);

//     for (int i = 0; i < MPT_SET_COUNT; ++i) {
//         for (int j = 0; j < MPT_WAYS; ++j) {
//             MPTCacheEntry entry = mpt_cache[i][j];
//             if (mpt_is_valid(entry) && mpt_extract_tag(entry) == tag) {
//                 mpt_cache[i][j] = 0; 
//             }
//         }
//     }
// }


static void print_mpt_cache_table(void) {
    printf("MPT Cache State:\n");
    for (int i = 0; i < MPT_SET_COUNT; ++i) {
        for (int j = 0; j < MPT_WAYS; ++j) {
            MPTCacheEntry entry = mpt_cache[i][j];
            if (mpt_is_valid(entry)) {
                uint64_t tag = mpt_extract_tag(entry);
                uint8_t perms = mpt_extract_perms(entry);
                uint8_t size_class = mpt_extract_size_class(entry);
                uint64_t lru = (entry >> MPT_CACHE_LRU_SHIFT) & MPT_CACHE_LRU_MASK;
                printf("Set %d, ", i);
                printf("  Way %d: Tag=0x%lx, Perms=0x%x, SizeClass=%d, LRU=%lu\n",
                       j, tag, perms, size_class, lru);
            }
        }
    }
}

void mpt_cache_dump_stats(void) {
    uint64_t total = mpt_hits + mpt_misses;
    double hit_rate = total ? ((double)mpt_hits / total) * 100.0 : 0.0;
    printf("[QEMU] MPT cache stats:\n");
    printf("  Hits    : %lu\n", mpt_hits);
    printf("  Misses  : %lu\n", mpt_misses);
    printf("  Hit Rate: %.2f%%\n", hit_rate);

    uint64_t total_size_counts = size_4K_num + size_2M_num + size_1G_num;
    double size_4K_rate = total_size_counts ? ((double)size_4K_num / total_size_counts) * 100.0 : 0.0;
    double size_2M_rate = total_size_counts ? ((double)size_2M_num / total_size_counts) * 100.0 : 0.0;
    double size_1G_rate = total_size_counts ? ((double)size_1G_num / total_size_counts) * 100.0 : 0.0;
    printf("  Page Size Usage:\n");
    printf("    4K : %lu (%.2f%%)\n", size_4K_num, size_4K_rate);
    printf("    2M : %lu (%.2f%%)\n", size_2M_num, size_2M_rate);
    printf("    1G : %lu (%.2f%%)\n", size_1G_num, size_1G_rate);
    
    print_mpt_cache_table(); 
}