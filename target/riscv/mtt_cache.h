// mtt_cache.h
#ifndef MTT_CACHE_H
#define MTT_CACHE_H

#include <stdint.h>
#include <stdbool.h>

#define MTT_CACHE_SIZE 64

// Access types
#define ACCESS_LOAD  0
#define ACCESS_STORE 1
#define ACCESS_FETCH 2

// Permission bits
#define PERM_R 0x4
#define PERM_W 0x2
#define PERM_X 0x1

typedef struct {
    uint64_t pa_page;     // 4KiB aligned PA
    uint8_t sdid;         // Supervisor Domain ID
    uint8_t perms;        // RWX permission bits
    bool valid;
    uint64_t lru_counter; // For LRU replacement
} MTTCacheEntry;

// Initialize the MTT cache
void mtt_cache_init(void);

// Lookup an entry in the cache
bool mtt_cache_lookup(uint64_t pa, uint8_t sdid, int access_type);

// Insert a new entry into the cache
void mtt_cache_insert(uint64_t pa, uint8_t sdid, uint8_t perms);

// Flush the entire cache
void mtt_cache_flush(void);

// Invalidate a specific cache entry
void mtt_cache_invalidate(uint64_t pa_page, uint8_t sdid);

// Dump cache hit/miss statistics
void mtt_cache_dump_stats(void);

#endif // MTT_CACHE_H
