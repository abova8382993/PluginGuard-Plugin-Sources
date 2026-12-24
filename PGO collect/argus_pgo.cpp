#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "pg_accel.h"
#if defined(__clang_major__) && __clang_major__ >= 23
extern "C" {
extern char __start___llvm_prf_data[] __attribute__((weak, visibility("hidden")));
extern char __stop___llvm_prf_data[] __attribute__((weak, visibility("hidden")));
extern uint64_t __start___llvm_prf_cnts[] __attribute__((weak, visibility("hidden")));
extern uint64_t __stop___llvm_prf_cnts[] __attribute__((weak, visibility("hidden")));
extern char __start___llvm_prf_names[] __attribute__((weak, visibility("hidden")));
extern char __stop___llvm_prf_names[] __attribute__((weak, visibility("hidden")));
int __llvm_profile_runtime;
static uint64_t pg_prf_pad(uint64_t n) {
    return (8u - (n & 7u)) & 7u;
}
void __llvm_profile_reset_counters(void) {
    if (!__start___llvm_prf_cnts || !__stop___llvm_prf_cnts) return;
    size_t n = (size_t)((uintptr_t)__stop___llvm_prf_cnts - (uintptr_t)__start___llvm_prf_cnts);
    memset(__start___llvm_prf_cnts, 0, n);
}
uint64_t __llvm_profile_get_size_for_buffer(void) {
    if (!__start___llvm_prf_data || !__stop___llvm_prf_data ||
        !__start___llvm_prf_cnts || !__stop___llvm_prf_cnts ||
        !__start___llvm_prf_names || !__stop___llvm_prf_names) return 0;
    uint64_t data_sz = (uint64_t)((uintptr_t)__stop___llvm_prf_data - (uintptr_t)__start___llvm_prf_data);
    uint64_t cnts_sz = (uint64_t)((uintptr_t)__stop___llvm_prf_cnts - (uintptr_t)__start___llvm_prf_cnts);
    uint64_t names_sz = (uint64_t)((uintptr_t)__stop___llvm_prf_names - (uintptr_t)__start___llvm_prf_names);
    return 19u * 8u + data_sz + cnts_sz + names_sz + pg_prf_pad(names_sz);
}
int __llvm_profile_write_buffer(char* dst) {
    if (!dst || !__start___llvm_prf_data || !__stop___llvm_prf_data ||
        !__start___llvm_prf_cnts || !__stop___llvm_prf_cnts ||
        !__start___llvm_prf_names || !__stop___llvm_prf_names) return -1;
    uint64_t data_sz = (uint64_t)((uintptr_t)__stop___llvm_prf_data - (uintptr_t)__start___llvm_prf_data);
    uint64_t cnts_sz = (uint64_t)((uintptr_t)__stop___llvm_prf_cnts - (uintptr_t)__start___llvm_prf_cnts);
    uint64_t names_sz = (uint64_t)((uintptr_t)__stop___llvm_prf_names - (uintptr_t)__start___llvm_prf_names);
    if (data_sz % 72u != 0 || cnts_sz % sizeof(uint64_t) != 0) return -1;
    uint64_t pad = pg_prf_pad(names_sz);
    int64_t cnts_delta = (int64_t)((uintptr_t)__start___llvm_prf_cnts - (uintptr_t)__start___llvm_prf_data);
    int64_t names_delta = (int64_t)(uintptr_t)__start___llvm_prf_names;
    uint64_t hdr[19] = {
        0xff6c70726f667281ULL,
        (1ULL << 56) | 11ULL,
        0,
        data_sz / 72u,
        0,
        cnts_sz / sizeof(uint64_t),
        0,
        0,
        0,
        0,
        0,
        0,
        names_sz,
        (uint64_t)cnts_delta,
        0,
        (uint64_t)names_delta,
        0,
        0,
        2
    };
    char* p = dst;
    memcpy(p, hdr, sizeof(hdr));
    p += sizeof(hdr);
    memcpy(p, __start___llvm_prf_data, data_sz);
    p += data_sz;
    memcpy(p, __start___llvm_prf_cnts, cnts_sz);
    p += cnts_sz;
    memcpy(p, __start___llvm_prf_names, names_sz);
    p += names_sz;
    if (pad) memset(p, 0, pad);
    return 0;
}
PG_EXPORT uint64_t pg_profile_begin() {
    __llvm_profile_reset_counters();
    return __llvm_profile_get_size_for_buffer();
}
PG_EXPORT int pg_profile_read(char* dst, uint64_t capacity) {
    if (!dst || capacity != __llvm_profile_get_size_for_buffer()) return -1;
    return __llvm_profile_write_buffer(dst);
}
}
#else
extern "C" {
int __llvm_profile_runtime;
void __llvm_profile_reset_counters(void);
uint64_t __llvm_profile_get_size_for_buffer(void);
int __llvm_profile_write_buffer(char*);
PG_EXPORT uint64_t pg_profile_begin(){
    __llvm_profile_reset_counters();
    return __llvm_profile_get_size_for_buffer();
}
PG_EXPORT int pg_profile_read(char* dst, uint64_t capacity){
    if(!dst || capacity != __llvm_profile_get_size_for_buffer()) return -1;
    return __llvm_profile_write_buffer(dst);
}
}
#endif
