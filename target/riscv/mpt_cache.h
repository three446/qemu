/*
 * QEMU RISC-V SMMPT (Security Machine-level Memory Protection Tables) cache
 *
 * This provides a cache to accelerate lookup of the MPT table.
 */

#ifndef MPT_CACHE_H
#define MPT_CACHE_H

#include <stdint.h>
#include <stdbool.h>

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

/* Entry encoding */
#define MPT_CACHE_VALID_MASK      0x1ULL
#define MPT_CACHE_PERMS_MASK      0x7ULL
#define MPT_CACHE_PERMS_SHIFT     1
#define MPT_CACHE_TAG_SHIFT       4
#define MPT_CACHE_TAG_MASK        0xFFFFFFFFULL  /* 32-bit PPN + SDID (combined tag) */
#define MPT_CACHE_LRU_SHIFT       36
#define MPT_CACHE_LRU_MASK        0x3FFFFFFULL   /* 26-bit LRU tick */
#define MPT_CACHE_PAGE_SIZE_SHIFT 62
#define MPT_CACHE_PAGE_SIZE_MASK  0x3ULL         /* 2 bits for page size */

#define MPT_CACHE_SIZE 4096
#define MPT_SET_COUNT 1024
#define MPT_WAYS      4

typedef uint64_t MPTCacheEntry;

extern MPTCacheEntry mpt_cache[MPT_SET_COUNT][MPT_WAYS];
extern uint64_t mpt_lru_tick;
extern uint64_t mpt_hits, mpt_misses;
extern uint64_t last_used_page_size;
extern uint64_t size_4K_num, size_2M_num, size_1G_num;
extern const uint64_t page_size_mask[page_size_mask_num];

/* Encode/Decode helpers */
static inline uint64_t mpt_make_tag(uint64_t pa_page, uint8_t size_class) {
    return ((pa_page & (~(page_size_mask[size_class]))) >> 12);
}

static inline uint64_t mpt_extract_tag(MPTCacheEntry e) {
    return (e >> MPT_CACHE_TAG_SHIFT) & MPT_CACHE_TAG_MASK;
}

static inline uint8_t mpt_extract_perms(MPTCacheEntry e) {
    return (e >> MPT_CACHE_PERMS_SHIFT) & MPT_CACHE_PERMS_MASK;
}

static inline bool mpt_is_valid(MPTCacheEntry e) {
    return (e & MPT_CACHE_VALID_MASK);
}

static inline uint8_t mpt_extract_size_class(MPTCacheEntry e) {
    return (e >> MPT_CACHE_PAGE_SIZE_SHIFT) & MPT_CACHE_PAGE_SIZE_MASK;
}

static inline uint64_t mpt_make_entry(uint64_t tag, uint8_t perms, uint64_t lru_tick, uint8_t size_class) {
    return (MPT_CACHE_VALID_MASK |
            ((uint64_t)perms << MPT_CACHE_PERMS_SHIFT) |
            ((uint64_t)tag << MPT_CACHE_TAG_SHIFT) |
            ((lru_tick & MPT_CACHE_LRU_MASK) << MPT_CACHE_LRU_SHIFT) |
            ((uint64_t)size_class << MPT_CACHE_PAGE_SIZE_SHIFT)); 
}

/* API */
void mpt_cache_init(void);
bool mpt_cache_lookup(uint64_t pa, uint8_t sdid, uint8_t access_type, int *allowed_privs);
void mpt_cache_insert(uint64_t pa, uint8_t sdid, uint8_t perms, uint8_t size_class);
void mpt_cache_flush(void);
//void mpt_cache_invalidate(uint64_t pa_page, uint8_t sdid);
void mpt_cache_dump_stats(void);

#endif /* MPT_CACHE_H */