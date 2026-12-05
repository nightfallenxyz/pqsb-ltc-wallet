/* pqsb_u256.h — 256-bit unsigned arithmetic (4 x uint64, little-endian
 * limbs) and secp256k1, a direct port of qsb2/ecc.py.
 *
 * Not constant time (neither is the Python it ports). Keys are handled
 * in memory only and never logged. */
#ifndef PQSB_U256_H
#define PQSB_U256_H
#include <stdint.h>
#include <stddef.h>
#ifdef __cplusplus
extern "C" {
#endif
typedef struct { uint64_t w[4]; } u256; /* w[0] = least significant limb */
typedef struct { u256 x, y; int inf; } ec_pt; /* affine point, inf = point at infinity */
typedef struct { u256 x, y, z; } ec_jac; /* Jacobian: (X/Z^2, Y/Z^3), Z=0 is infinity */

extern const u256 PQSB_P;  /* field prime */
extern const u256 PQSB_N;  /* group order */
extern const ec_pt PQSB_G;

void u256_from_bytes_be(const uint8_t b[32], u256 *o);
void u256_to_bytes_be(const u256 *a, uint8_t b[32]);
void u256_from_u64(uint64_t v, u256 *o);
int  u256_is_zero(const u256 *a);
int  u256_cmp(const u256 *a, const u256 *b); /* -1, 0, 1 */
int  u256_eq(const u256 *a, const u256 *b);
void u256_add(const u256 *a, const u256 *b, u256 *o); /* mod 2^256, no reduction */
void u256_sub(const u256 *a, const u256 *b, u256 *o); /* mod 2^256 */
void u256_addmod(const u256 *a, const u256 *b, const u256 *m, u256 *o);
void u256_submod(const u256 *a, const u256 *b, const u256 *m, u256 *o);
void u256_mulmod(const u256 *a, const u256 *b, const u256 *m, u256 *o);
void u256_invmod(const u256 *a, const u256 *m, u256 *o); /* a^-1 mod m, a != 0 */
void u256_powmod(const u256 *a, const u256 *e, const u256 *m, u256 *o);

/* secp256k1 */
void ec_mul(const u256 *k, const ec_pt *pt, ec_pt *o); /* k*pt, k mod N */
void ec_mul_g(const u256 *k, ec_pt *o);
void ec_compress(const ec_pt *pt, uint8_t out[33]);
int  ec_decompress(const uint8_t b[33], ec_pt *o); /* 1 ok, 0 invalid */
int  ec_lift_x(const u256 *x, int odd, ec_pt *o);
int  ec_on_curve(const ec_pt *pt);
int  ec_verify(const ec_pt *pub, const u256 *z, const u256 *r, const u256 *s);
int  ec_sign(const u256 *key, const u256 *z, u256 *r, u256 *s); /* RFC 6979, low-s; 1 ok */
size_t ec_der(const u256 *r, const u256 *s, uint8_t hashtype, uint8_t *out); /* returns length */
int  ec_parse_der(const uint8_t *sig, size_t len, u256 *r, u256 *s, uint8_t *hashtype);
size_t ec_der_len(const u256 *v);
#ifdef __cplusplus
}
#endif
#endif
