#ifndef PG_ACCEL_H
#define PG_ACCEL_H

#include <stdint.h>
#include <stddef.h>

#if defined(_WIN32)
#define PG_EXPORT __declspec(dllexport)
#else
#define PG_EXPORT __attribute__((visibility("default")))
#endif

#ifdef __cplusplus
extern "C" {
#endif

PG_EXPORT int pg_accel_init(void);
PG_EXPORT float pg_calc_entropy(const char* text, int len);
PG_EXPORT int pg_model_load(const char* npz_path);
PG_EXPORT void pg_model_unload(void);
PG_EXPORT int pg_model_is_loaded(void);
PG_EXPORT int pg_model_rows(void);
PG_EXPORT int pg_model_malware_rows(void);
PG_EXPORT int pg_model_format(void);
PG_EXPORT void pg_eval_chunks_dual(const char* joined_texts, int text_len, float* out_sims, int chunk_count);
PG_EXPORT int pg_eval_v4_sparse(const uint8_t* wire, int wire_len, int n_chunks, float* out_scores, int out_cap);
PG_EXPORT int pg_scan_dex(const uint8_t* dex_bytes, int dex_len, char* out_buf, int out_cap);
PG_EXPORT int pg_scan_so(const uint8_t* so_bytes, int so_len, char* out_buf, int out_cap);
PG_EXPORT int pg_xor_deobf(const uint8_t* raw, int raw_len, const char* hex_keys_str, char* out_buf, int out_cap, int* out_stages);

#ifdef __cplusplus
}
#endif

#endif
