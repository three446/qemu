// mpt_cache.c
#include "mpt_cache.h"
#include <stdio.h>
#include <string.h>

MPTCacheEntry mpt_cache[MPT_SET_COUNT][MPT_WAYS];
uint64_t mpt_lru_tick = 0;

uint64_t mpt_hits = 0;
uint64_t mpt_misses = 0;
uint64_t last_used_page_size = MAX_SIZE;
#if defined(TARGET_RISCV32)
const int page_size_mask[2] = {0xFFF, 0x3FFFFF};
#else
const int page_size_mask[3] = {0xFFF, 0x1FFFFF, 0x3FFFFFFF};
#endif

static inline int mpt_hash_index(uint64_t tag) {
    return (tag >> 12) % MPT_SET_COUNT;  // 更合理的 hash
}

void mpt_cache_init(void) {
    memset(mpt_cache, 0, sizeof(mpt_cache));
    mpt_lru_tick = 0;
    mpt_hits = 0;
    mpt_misses = 0;
    last_used_page_size = MAX_SIZE;
}

bool mpt_cache_lookup(uint64_t pa, uint8_t sdid, uint8_t access_type, int *allowed_privs)
{
    // Check last used page size first
    uint64_t pa_page = pa & ~page_size_mask[last_used_page_size];
    uint64_t tag = mpt_make_tag(pa_page, last_used_page_size);
    int set = (tag ^ (tag >> 3)) % MPT_SET_COUNT;   // address scrambling

    for (int i = 0; i < MPT_WAYS; i++) {
        MPTCacheEntry entry = mpt_cache[set][i];

        if (mpt_is_valid(entry) && mpt_extract_tag(entry) == tag 
            && mpt_extract_size_class(entry) == last_used_page_size) {
            uint8_t perms = mpt_extract_perms(entry);

            if ((access_type == ACCESS_LOAD  && (perms & PERM_R)) ||
                (access_type == ACCESS_STORE && (perms & PERM_W)) ||
                (access_type == ACCESS_FETCH && (perms & PERM_X))) {
                mpt_cache[set][i] = (entry & ~(MPT_CACHE_LRU_MASK << MPT_CACHE_LRU_SHIFT)) |
                (mpt_lru_tick++ << MPT_CACHE_LRU_SHIFT);

                mpt_hits++;
                *allowed_privs = perms;
                return true;
            }

            mpt_misses++;
        }
    }
    // Check other page sizes
    for (int size_class = MAX_SIZE; size_class >= 0; size_class--) {
        if (size_class == last_used_page_size) {
            continue; // Already checked
        }
        pa_page = pa & ~page_size_mask[size_class];
        tag = mpt_make_tag(pa_page, size_class);
        set = (tag ^ (tag >> 3)) % MPT_SET_COUNT;   // address scrambling

        for (int i = 0; i < MPT_WAYS; i++) {
            MPTCacheEntry entry = mpt_cache[set][i];

            if (mpt_is_valid(entry) && mpt_extract_tag(entry) == tag 
                && mpt_extract_size_class(entry) == size_class) {
                uint8_t perms = mpt_extract_perms(entry);

                if ((access_type == ACCESS_LOAD  && (perms & PERM_R)) ||
                    (access_type == ACCESS_STORE && (perms & PERM_W)) ||
                    (access_type == ACCESS_FETCH && (perms & PERM_X))) {
                    mpt_cache[set][i] = (entry & ~(MPT_CACHE_LRU_MASK << MPT_CACHE_LRU_SHIFT)) |
                    (mpt_lru_tick++ << MPT_CACHE_LRU_SHIFT);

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
    uint64_t pa_page = pa & ~page_size_mask[size_class];
    uint64_t tag = mpt_make_tag(pa_page, size_class);
    int set = (tag ^ (tag >> 3)) % MPT_SET_COUNT;

    int victim = -1;
    uint64_t oldest = (uint64_t)-1;

    for (int i = 0; i < MPT_WAYS; i++) {
        entry = mpt_cache[set][i];

        if (mpt_is_valid(entry) && mpt_extract_tag(entry) == tag) {
            // Merge permissions if already exists
            uint8_t old_perms = mpt_extract_perms(entry);
            uint64_t new_entry = mpt_make_entry(tag, old_perms | perms, ++mpt_lru_tick, size_class);
            mpt_cache[set][i] = new_entry;
            return;
        }
    }

    for (int i = 0; i < MPT_WAYS; i++) {
        entry = mpt_cache[set][i];

        // Find victim: invalid or oldest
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

    // Replace victim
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
//                 mpt_cache[i][j] = 0; // Invalidate
//             }
//         }
//     }
// }



void mpt_cache_dump_stats(void) {
    uint64_t total = mpt_hits + mpt_misses;
    double hit_rate = total ? ((double)mpt_hits / total * 100.0) : 0.0;
    printf("[MPT Cache] Hits: %lu, Misses: %lu, Hit Rate: %.2f%%\n",
           mpt_hits, mpt_misses, hit_rate);
}