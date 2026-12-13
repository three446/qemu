/*
 * QEMU RISC-V SMMPT (Security Machine-level Memory Protection Tables) cache
 *
 * This provides a cache to accelerate lookup of the MPT table.
 */

#ifndef MPT_CACHE_H
#define MPT_CACHE_H

#include <stdbool.h>
#include <stdint.h>

/* Access types */
#define ACCESS_LOAD  0
#define ACCESS_STORE 1
#define ACCESS_FETCH 2

/* Permission bits */
#define PERM_R 0x4
#define PERM_W 0x2
#define PERM_X 0x1

/* Page size */
#define SIZE_4K 0
#if defined(TARGET_RISCV32)
#define SIZE_4M 1
#define MAX_SIZE SIZE_4M
#define page_size_mask_num 2
#define page_size_mask_seq {0xFFFULL, 0x3FFFFFULL}
#else
#define SIZE_2M 1
#define SIZE_1G 2
#define MAX_SIZE SIZE_1G
#define page_size_mask_num 3
#define page_size_mask_seq {0xFFFULL, 0x1FFFFFULL, 0x3FFFFFFFULL}
#endif

#define MPT_CACHE_SIZE 4096
#define MPT_SET_COUNT 1024
#define MPT_WAYS      4

/*
 * Keep the complete physical-page tag and the SDID in separate fields. The
 * previous packed representation truncated the tag to 32 bits and did not
 * include SDID in lookup matching, even though the API accepted an SDID.
 */
typedef struct MPTCacheEntry {
    uint64_t tag;
    uint64_t lru;
    uint8_t sdid;
    uint8_t perms;
    uint8_t size_class;
    bool valid;
} MPTCacheEntry;

/* One instance is embedded in each CPURISCVState (one cache per hart). */
typedef struct MPTCache {
    MPTCacheEntry sets[MPT_SET_COUNT][MPT_WAYS];
    uint64_t lru_tick;
    uint64_t hits;
    uint64_t misses;
    uint64_t size_4k_num;
    uint64_t size_2m_num;
    uint64_t size_1g_num;
    uint8_t last_used_page_size;
} MPTCache;

extern const uint64_t page_size_mask[page_size_mask_num];

static inline uint64_t mpt_make_tag(uint64_t pa, uint8_t size_class)
{
    return (pa & ~page_size_mask[size_class]) >> 12;
}

void mpt_cache_init(MPTCache *cache);
void mpt_cache_reset_stats(MPTCache *cache);
bool mpt_cache_lookup(MPTCache *cache, uint64_t pa, uint8_t sdid,
                      int *allowed_privs);
void mpt_cache_insert(MPTCache *cache, uint64_t pa, uint8_t sdid,
                      uint8_t perms, uint8_t size_class);
void mpt_cache_flush(MPTCache *cache);
void mpt_cache_dump_stats(const MPTCache *cache, uint64_t hartid);

#endif /* MPT_CACHE_H */
