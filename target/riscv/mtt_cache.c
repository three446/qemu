// mtt_cache.c
#include "mtt_cache.h"
#include <stdio.h>
#include <string.h>

static MTTCacheEntry mtt_cache[MTT_CACHE_SIZE];
static uint64_t mtt_lru_tick = 0;

static uint64_t mtt_hits = 0;
static uint64_t mtt_misses = 0;

void mtt_cache_init(void) {
    memset(mtt_cache, 0, sizeof(mtt_cache));
    mtt_lru_tick = 0;
    mtt_hits = 0;
    mtt_misses = 0;
}

bool mtt_cache_lookup(uint64_t pa, uint8_t sdid, int access_type) {
    uint64_t pa_page = pa & ~0xFFFULL;
    for (int i = 0; i < MTT_CACHE_SIZE; ++i) {
        if (mtt_cache[i].valid &&
            mtt_cache[i].pa_page == pa_page &&
            mtt_cache[i].sdid == sdid) {
            mtt_cache[i].lru_counter = ++mtt_lru_tick;
            mtt_hits++;

            uint8_t perms = mtt_cache[i].perms;
            if ((access_type == 0 && (perms & 0x4)) || // LOAD
                (access_type == 1 && (perms & 0x2)) || // STORE
                (access_type == 2 && (perms & 0x1))) { // FETCH
                return true;
            }
            return false;
        }
    }
    mtt_misses++;
    return false;
}

void mtt_cache_insert(uint64_t pa, uint8_t sdid, uint8_t perms) {
    uint64_t pa_page = pa & ~0xFFFULL;
    int victim = 0;
    uint64_t oldest = mtt_cache[0].lru_counter;

    for (int i = 1; i < MTT_CACHE_SIZE; ++i) {
        if (!mtt_cache[i].valid) {
            victim = i;
            break;
        } else if (mtt_cache[i].lru_counter < oldest) {
            victim = i;
            oldest = mtt_cache[i].lru_counter;
        }
    }

    mtt_cache[victim].pa_page = pa_page;
    mtt_cache[victim].sdid = sdid;
    mtt_cache[victim].perms = perms;
    mtt_cache[victim].valid = true;
    mtt_cache[victim].lru_counter = ++mtt_lru_tick;
}

void mtt_cache_flush(void) {
    for (int i = 0; i < MTT_CACHE_SIZE; ++i) {
        mtt_cache[i].valid = false;
    }
}

void mtt_cache_invalidate(uint64_t pa_page, uint8_t sdid) {
    for (int i = 0; i < MTT_CACHE_SIZE; ++i) {
        if (mtt_cache[i].valid &&
            mtt_cache[i].pa_page == pa_page &&
            mtt_cache[i].sdid == sdid) {
            mtt_cache[i].valid = false;
        }
    }
}

void mtt_cache_dump_stats(void) {
    uint64_t total = mtt_hits + mtt_misses;
    double hit_rate = total ? ((double)mtt_hits / total * 100.0) : 0.0;
    printf("[MTT Cache] Hits: %lu, Misses: %lu, Hit Rate: %.2f%%\n",
           mtt_hits, mtt_misses, hit_rate);
}
