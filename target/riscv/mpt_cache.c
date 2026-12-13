/*
 * QEMU RISC-V SMMPT (Security Machine-level Memory Protection Tables) cache
 *
 * This provides a cache to accelerate lookup of the MPT table.
 */

#include "qemu/osdep.h"
#include "mpt_cache.h"

const uint64_t page_size_mask[page_size_mask_num] = page_size_mask_seq;

static inline unsigned int mpt_hash_index(uint64_t tag, uint8_t sdid)
{
    uint64_t hash_val = tag ^ (tag >> 10) ^ (tag >> 20);

    /* Mix the protection-domain identifier into the set selection. */
    hash_val ^= (uint64_t)sdid * 0x9e3779b97f4a7c15ULL;
    return hash_val % MPT_SET_COUNT;
}

static inline bool mpt_cache_entry_matches(const MPTCacheEntry *entry,
                                           uint64_t tag, uint8_t sdid,
                                           uint8_t size_class)
{
    return entry->valid && entry->tag == tag && entry->sdid == sdid &&
           entry->size_class == size_class;
}

void mpt_cache_reset_stats(MPTCache *cache)
{
    cache->hits = 0;
    cache->misses = 0;
    cache->size_4k_num = 0;
    cache->size_2m_num = 0;
    cache->size_1g_num = 0;
}

void mpt_cache_init(MPTCache *cache)
{
    memset(cache, 0, sizeof(*cache));
    cache->last_used_page_size = MAX_SIZE;
}

static bool mpt_cache_lookup_size(MPTCache *cache, uint64_t pa, uint8_t sdid,
                                  uint8_t size_class, int *allowed_privs)
{
    uint64_t tag = mpt_make_tag(pa, size_class);
    unsigned int set = mpt_hash_index(tag, sdid);
    int way;

    for (way = 0; way < MPT_WAYS; way++) {
        MPTCacheEntry *entry = &cache->sets[set][way];

        if (!mpt_cache_entry_matches(entry, tag, sdid, size_class)) {
            continue;
        }

        entry->lru = ++cache->lru_tick;
        cache->hits++;
        cache->last_used_page_size = size_class;
        *allowed_privs = entry->perms;
        return true;
    }

    return false;
}

bool mpt_cache_lookup(MPTCache *cache, uint64_t pa, uint8_t sdid,
                      int *allowed_privs)
{
    int size_class;

    /* The most recently successful page size is the likely next hit. */
    if (mpt_cache_lookup_size(cache, pa, sdid,
                              cache->last_used_page_size, allowed_privs)) {
        return true;
    }

    for (size_class = MAX_SIZE; size_class >= 0; size_class--) {
        if (size_class == cache->last_used_page_size) {
            continue;
        }
        if (mpt_cache_lookup_size(cache, pa, sdid, size_class,
                                  allowed_privs)) {
            return true;
        }
    }

    cache->misses++;
    return false;
}

void mpt_cache_insert(MPTCache *cache, uint64_t pa, uint8_t sdid,
                      uint8_t perms, uint8_t size_class)
{
    uint64_t tag = mpt_make_tag(pa, size_class);
    unsigned int set = mpt_hash_index(tag, sdid);
    MPTCacheEntry *victim = NULL;
    int way;

    for (way = 0; way < MPT_WAYS; way++) {
        MPTCacheEntry *entry = &cache->sets[set][way];

        if (mpt_cache_entry_matches(entry, tag, sdid, size_class)) {
            /* The MPT walk returned the complete authoritative permission. */
            entry->perms = perms;
            entry->lru = ++cache->lru_tick;
            return;
        }

        if (!entry->valid) {
            victim = entry;
            break;
        }
    }

    if (!victim) {
        victim = &cache->sets[set][0];
        for (way = 1; way < MPT_WAYS; way++) {
            if (cache->sets[set][way].lru < victim->lru) {
                victim = &cache->sets[set][way];
            }
        }
    }

    victim->tag = tag;
    victim->lru = ++cache->lru_tick;
    victim->sdid = sdid;
    victim->perms = perms;
    victim->size_class = size_class;
    victim->valid = true;
}

void mpt_cache_flush(MPTCache *cache)
{
    int set;
    int way;

    for (set = 0; set < MPT_SET_COUNT; set++) {
        for (way = 0; way < MPT_WAYS; way++) {
            cache->sets[set][way].valid = false;
        }
    }

    cache->lru_tick = 0;
    cache->last_used_page_size = MAX_SIZE;
}

static void print_mpt_cache_table(const MPTCache *cache)
{
    int set;
    int way;

    printf("MPT Cache State:\n");
    for (set = 0; set < MPT_SET_COUNT; set++) {
        for (way = 0; way < MPT_WAYS; way++) {
            const MPTCacheEntry *entry = &cache->sets[set][way];

            if (!entry->valid) {
                continue;
            }

            printf("Set %d, Way %d: Tag=0x%" PRIx64
                   ", SDID=%u, Perms=0x%x, SizeClass=%u, LRU=%" PRIu64
                   "\n", set, way, entry->tag, entry->sdid, entry->perms,
                   entry->size_class, entry->lru);
        }
    }
}

void mpt_cache_dump_stats(const MPTCache *cache, uint64_t hartid)
{
    uint64_t total = cache->hits + cache->misses;
    double hit_rate = total ? ((double)cache->hits / total) * 100.0 : 0.0;

    printf("[QEMU] MPT cache stats for hart=%" PRIu64 ":\n", hartid);
    printf("  Hits    : %" PRIu64 "\n", cache->hits);
    printf("  Misses  : %" PRIu64 "\n", cache->misses);
    printf("  Hit Rate: %.2f%%\n", hit_rate);
    printf("[QEMU] MPT cache missed page sizes:\n");
    printf("  4K Pages : %" PRIu64 "\n", cache->size_4k_num);
#if defined(TARGET_RISCV32)
    printf("  4M Pages : %" PRIu64 "\n", cache->size_2m_num);
#else
    printf("  2M Pages : %" PRIu64 "\n", cache->size_2m_num);
    printf("  1G Pages : %" PRIu64 "\n", cache->size_1g_num);
#endif
    print_mpt_cache_table(cache);
}
