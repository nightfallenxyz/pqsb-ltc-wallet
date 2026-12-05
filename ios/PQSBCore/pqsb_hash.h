/* pqsb_hash.h — SHA-256, RIPEMD-160, HASH160, HMAC-SHA-256, PBKDF2.
 *
 * Portable C, no platform headers. SHA-256 is the plain (non-SIMD) form;
 * the solver's own SHA-256 paths (sha256_armv8.h / sha256_x86.h, and the
 * cpu_wide vector code) are used only inside the search itself, where
 * speed matters. The functions here are used for lock/script/digest
 * construction, which runs a few hundred hashes at most.
 */
#ifndef PQSB_HASH_H
#define PQSB_HASH_H
#include <stdint.h>
#include <stddef.h>
#ifdef __cplusplus
extern "C" {
#endif
void pqsb_sha256(const uint8_t *data, size_t len, uint8_t out[32]);
/* SHA-256 midstate after whole blocks, and one compression of a 64-byte
 * block from a state (used by the solver job builder, which ports
 * qsb2/solver.py _compress/_digest_block). */
void pqsb_sha256_midstate(const uint8_t *data, size_t len, uint32_t state[8]);
void pqsb_sha256_compress(uint32_t state[8], const uint8_t block[64]);
void pqsb_sha256_compress_rounds(uint32_t state[8], const uint8_t *block, int rounds);
/* Working variables after `rounds` rounds, WITHOUT the feed-forward add
 * (qsb2/solver.py _compress). */
void pqsb_sha256_rounds_nofeed(const uint32_t state[8], const uint8_t *block, int rounds, uint32_t out[8]);
void pqsb_sha256d(const uint8_t *data, size_t len, uint8_t out[32]);
/* SHA-256 of a message given as a midstate + one final block is handled by
 * the job builder in pqsb_lock.c; these helpers cover the general case. */
void pqsb_ripemd160(const uint8_t *data, size_t len, uint8_t out[20]);
void pqsb_hash160(const uint8_t *data, size_t len, uint8_t out[20]);
void pqsb_hmac_sha256(const uint8_t *key, size_t key_len,
                      const uint8_t *data, size_t data_len, uint8_t out[32]);
void pqsb_pbkdf2_hmac_sha256(const uint8_t *password, size_t pw_len,
                             const uint8_t *salt, size_t salt_len,
                             uint32_t iterations, uint8_t *out, size_t out_len);
#ifdef __cplusplus
}
#endif
#endif
