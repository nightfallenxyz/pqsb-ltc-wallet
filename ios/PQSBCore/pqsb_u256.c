/* pqsb_u256.c — port of qsb2/ecc.py to C. */
#include "pqsb_u256.h"
#include "pqsb_hash.h"
#include <string.h>

const u256 PQSB_P = {{0xFFFFFFFEFFFFFC2FULL, 0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL}};
const u256 PQSB_N = {{0xBFD25E8CD0364141ULL, 0xBAAEDCE6AF48A03BULL, 0xFFFFFFFFFFFFFFFEULL, 0xFFFFFFFFFFFFFFFFULL}};
const ec_pt PQSB_G = { {{0x59F2815B16F81798ULL, 0x029BFCDB2DCE28D9ULL, 0x55A06295CE870B07ULL, 0x79BE667EF9DCBBACULL}},
                       {{0x9C47D08FFB10D4B8ULL, 0xFD17B448A6855419ULL, 0x5DA4FBFC0E1108A8ULL, 0x483ADA7726A3C465ULL}}, 0 };

void u256_from_bytes_be(const uint8_t b[32], u256 *o) {
    for (int i = 0; i < 4; i++) {
        uint64_t v = 0;
        for (int j = 0; j < 8; j++) v = (v << 8) | b[(3 - i) * 8 + j];
        o->w[i] = v;
    }
}
void u256_to_bytes_be(const u256 *a, uint8_t b[32]) {
    for (int i = 0; i < 4; i++) for (int j = 0; j < 8; j++) b[(3 - i) * 8 + j] = (uint8_t)(a->w[i] >> (56 - 8 * j));
}
void u256_from_u64(uint64_t v, u256 *o) { o->w[0] = v; o->w[1] = o->w[2] = o->w[3] = 0; }
int u256_is_zero(const u256 *a) { return !(a->w[0] | a->w[1] | a->w[2] | a->w[3]); }
int u256_cmp(const u256 *a, const u256 *b) {
    for (int i = 3; i >= 0; i--) { if (a->w[i] < b->w[i]) return -1; if (a->w[i] > b->w[i]) return 1; }
    return 0;
}
int u256_eq(const u256 *a, const u256 *b) { return u256_cmp(a, b) == 0; }
void u256_add(const u256 *a, const u256 *b, u256 *o) {
    unsigned __int128 c = 0;
    for (int i = 0; i < 4; i++) { c = (unsigned __int128)a->w[i] + b->w[i] + (uint64_t)c; o->w[i] = (uint64_t)c; c >>= 64; }
}
void u256_sub(const u256 *a, const u256 *b, u256 *o) {
    /* a - b mod 2^256 = a + ~b + 1. Copy b first: callers pass o == b
     * (e.g. u256_sub(&PQSB_P, &e, &e) for m-2), so this must be alias-safe. */
    uint64_t bb[4]; for (int i = 0; i < 4; i++) bb[i] = b->w[i];
    unsigned __int128 c = 1;
    for (int i = 0; i < 4; i++) { c = (unsigned __int128)a->w[i] + ~bb[i] + (uint64_t)c; o->w[i] = (uint64_t)c; c >>= 64; }
}
/* 512-bit product helpers */
typedef struct { uint64_t w[8]; } u512;
static void u512_mul(const u256 *a, const u256 *b, u512 *o) {
    memset(o, 0, sizeof *o);
    for (int i = 0; i < 4; i++) {
        unsigned __int128 c = 0;
        for (int j = 0; j < 4; j++) {
            c += (unsigned __int128)a->w[i] * b->w[j] + o->w[i + j];
            o->w[i + j] = (uint64_t)c; c >>= 64;
        }
        o->w[i + 4] = (uint64_t)c;
    }
}
static int u512_cmp_u256(const u512 *a, const u256 *b) {
    if (a->w[4] | a->w[5] | a->w[6] | a->w[7]) return 1;
    u256 t; for (int i = 0; i < 4; i++) t.w[i] = a->w[i];
    return u256_cmp(&t, b);
}
/* Reduce a 512-bit value mod m (m is P or N, both ~2^256): shift-and-subtract
 * long division. Slow but only used a few hundred times per lock. */
static void u512_mod(const u512 *in, const u256 *m, u256 *o) {
    /* Work on a bit array: remainder r (257 bits) over the 512 bits, MSB first. */
    uint64_t r[5] = {0,0,0,0,0}; /* r as 320-bit, little-endian limbs, value < 2*m */
    for (int bit = 511; bit >= 0; bit--) {
        /* r = 2*r + bit */
        uint64_t carry = 0;
        for (int i = 0; i < 5; i++) { uint64_t nc = r[i] >> 63; r[i] = (r[i] << 1) | carry; carry = nc; }
        if ((in->w[bit / 64] >> (bit % 64)) & 1) r[0] |= 1;
        /* if r >= m, r -= m (m fits in 4 limbs; r[4] is the overflow limb) */
        int ge;
        if (r[4]) ge = 1;
        else {
            u256 t; for (int i = 0; i < 4; i++) t.w[i] = r[i];
            ge = u256_cmp(&t, m) >= 0;
        }
        if (ge) {
            uint64_t borrow = 0;
            for (int i = 0; i < 4; i++) {
                __int128 d = (__int128)r[i] - m->w[i] - borrow;
                r[i] = (uint64_t)d; borrow = d < 0 ? 1 : 0;
            }
            r[4] -= borrow;
        }
    }
    for (int i = 0; i < 4; i++) o->w[i] = r[i];
}
void u256_addmod(const u256 *a, const u256 *b, const u256 *m, u256 *o) {
    u512 p; memset(&p, 0, sizeof p);
    unsigned __int128 c = 0;
    for (int i = 0; i < 4; i++) { c = (unsigned __int128)a->w[i] + b->w[i] + (uint64_t)c; p.w[i] = (uint64_t)c; c >>= 64; }
    p.w[4] = (uint64_t)c;
    u512_mod(&p, m, o);
}
void u256_submod(const u256 *a, const u256 *b, const u256 *m, u256 *o) {
    u256 t;
    if (u256_cmp(a, b) >= 0) { u256_sub(a, b, &t); *o = t; }
    else { u256 tmp; u256_sub(b, a, &tmp); u256_sub(m, &tmp, o); }
}
void u256_mulmod(const u256 *a, const u256 *b, const u256 *m, u256 *o) {
    u512 p; u512_mul(a, b, &p); u512_mod(&p, m, o);
}
void u256_powmod(const u256 *a, const u256 *e, const u256 *m, u256 *o) {
    u256 result; u256_from_u64(1, &result);
    u256 base = *a;
    for (int bit = 255; bit >= 0; bit--) {
        u256_mulmod(&result, &result, m, &result);
        if ((e->w[bit / 64] >> (bit % 64)) & 1) u256_mulmod(&result, &base, m, &result);
    }
    *o = result;
}
void u256_invmod(const u256 *a, const u256 *m, u256 *o) {
    /* Fermat: a^(m-2) mod m (m is prime). */
    u256 e; u256_from_u64(2, &e);
    u256_sub(m, &e, &e);
    u256_powmod(a, &e, m, o);
}

/* ---- secp256k1, Jacobian ---- */
static void jac_dbl(const ec_jac *p, ec_jac *o) {
    if (p->z.w[0]==0 && p->z.w[1]==0 && p->z.w[2]==0 && p->z.w[3]==0) { *o = *p; return; }
    u256 yy, s, m, x3, y3, z3, t;
    u256_mulmod(&p->y, &p->y, &PQSB_P, &yy);
    u256_mulmod(&p->x, &yy, &PQSB_P, &s); /* S = 4*X*YY: do below stepwise */
    /* S = 4*X*YY */
    u256 two, four; u256_from_u64(2, &two); u256_from_u64(4, &four);
    u256_mulmod(&four, &p->x, &PQSB_P, &t); u256_mulmod(&t, &yy, &PQSB_P, &s);
    /* M = 3*X^2 */
    u256 three; u256_from_u64(3, &three);
    u256_mulmod(&p->x, &p->x, &PQSB_P, &t); u256_mulmod(&three, &t, &PQSB_P, &m);
    /* X3 = M^2 - 2S */
    u256_mulmod(&m, &m, &PQSB_P, &x3);
    u256_mulmod(&two, &s, &PQSB_P, &t); u256_submod(&x3, &t, &PQSB_P, &x3);
    /* Y3 = M*(S-X3) - 8*YY^2 */
    u256_mulmod(&yy, &yy, &PQSB_P, &t); u256_mulmod(&t, &four, &PQSB_P, &t); u256_mulmod(&t, &two, &PQSB_P, &t); /* 8*YY^2 */
    u256_submod(&s, &x3, &PQSB_P, &y3); u256_mulmod(&m, &y3, &PQSB_P, &y3); u256_submod(&y3, &t, &PQSB_P, &y3);
    /* Z3 = 2*Y*Z */
    u256_mulmod(&two, &p->y, &PQSB_P, &t); u256_mulmod(&t, &p->z, &PQSB_P, &z3);
    o->x = x3; o->y = y3; o->z = z3;
}
static void jac_add(const ec_jac *p, const ec_jac *q, ec_jac *o) {
    if (u256_is_zero(&p->z)) { *o = *q; return; }
    if (u256_is_zero(&q->z)) { *o = *p; return; }
    u256 z1z1, z2z2, u1, s1, h, r, hh, hhh, v, x3, y3, z3, t;
    u256_mulmod(&p->z, &p->z, &PQSB_P, &z1z1);
    u256_mulmod(&q->z, &q->z, &PQSB_P, &z2z2);
    u256_mulmod(&p->x, &z2z2, &PQSB_P, &u1);
    u256_mulmod(&p->y, &q->z, &PQSB_P, &t); u256_mulmod(&t, &z2z2, &PQSB_P, &s1);
    u256_mulmod(&q->x, &z1z1, &PQSB_P, &t); u256_submod(&t, &u1, &PQSB_P, &h);
    u256_mulmod(&q->y, &p->z, &PQSB_P, &t); u256_mulmod(&t, &z1z1, &PQSB_P, &t); u256_submod(&t, &s1, &PQSB_P, &r);
    if (u256_is_zero(&h)) {
        if (u256_is_zero(&r)) { jac_dbl(p, o); return; }
        memset(o, 0, sizeof *o); return; /* infinity: Z=0 */
    }
    u256_mulmod(&h, &h, &PQSB_P, &hh);
    u256_mulmod(&h, &hh, &PQSB_P, &hhh);
    u256_mulmod(&u1, &hh, &PQSB_P, &v);
    u256_mulmod(&r, &r, &PQSB_P, &x3);
    u256_submod(&x3, &hhh, &PQSB_P, &x3);
    static const u256 TWO = {{2,0,0,0}};
    u256_mulmod(&v, &TWO, &PQSB_P, &t); u256_submod(&x3, &t, &PQSB_P, &x3);
    u256_submod(&v, &x3, &PQSB_P, &y3); u256_mulmod(&r, &y3, &PQSB_P, &y3);
    u256_mulmod(&s1, &hhh, &PQSB_P, &t); u256_submod(&y3, &t, &PQSB_P, &y3);
    u256_mulmod(&h, &p->z, &PQSB_P, &t); u256_mulmod(&t, &q->z, &PQSB_P, &z3);
    o->x = x3; o->y = y3; o->z = z3;
}
static void jac_add_affine(const ec_jac *p, const ec_pt *q, ec_jac *o) {
    ec_jac jq; jq.x = q->x; jq.y = q->y; u256_from_u64(1, &jq.z);
    jac_add(p, &jq, o);
}
static void jac_to_affine(const ec_jac *p, ec_pt *o) {
    if (u256_is_zero(&p->z)) { o->inf = 1; return; }
    u256 zi, zz; u256_invmod(&p->z, &PQSB_P, &zi);
    u256_mulmod(&zi, &zi, &PQSB_P, &zz);
    u256_mulmod(&p->x, &zz, &PQSB_P, &o->x);
    u256_mulmod(&zz, &zi, &PQSB_P, &zz); u256_mulmod(&p->y, &zz, &PQSB_P, &o->y);
    o->inf = 0;
}
static void ec_mul_jac(const u256 *k, const ec_pt *pt, ec_jac *o) {
    /* Double-and-add, MSB first (simple; lock ops are few). */
    ec_jac acc; memset(&acc, 0, sizeof acc); acc.z = (u256){{0,0,0,0}};
    /* infinity in Jacobian is Z=0; set acc to (1,1,0) */
    acc.x = (u256){{1,0,0,0}}; acc.y = (u256){{1,0,0,0}};
    int started = 0;
    for (int bit = 255; bit >= 0; bit--) {
        if (started) jac_dbl(&acc, &acc);
        if ((k->w[bit / 64] >> (bit % 64)) & 1) {
            if (!started) { acc.x = pt->x; acc.y = pt->y; u256_from_u64(1, &acc.z); started = 1; }
            else jac_add_affine(&acc, pt, &acc);
        }
    }
    *o = acc;
}
void ec_mul(const u256 *k, const ec_pt *pt, ec_pt *o) {
    u256 kk; /* k mod N */
    u256 tmp; /* reduce: k < 2^256, N close to 2^256; use mod via u512 trick: if k>=N subtract */
    kk = *k;
    if (u256_cmp(&kk, &PQSB_N) >= 0) u256_sub(&kk, &PQSB_N, &tmp), kk = tmp;
    if (pt->inf || u256_is_zero(&kk)) { o->inf = 1; return; }
    ec_jac j; ec_mul_jac(&kk, pt, &j); jac_to_affine(&j, o);
    (void)tmp;
}
void ec_mul_g(const u256 *k, ec_pt *o) { ec_mul(k, &PQSB_G, o); }
void ec_compress(const ec_pt *pt, uint8_t out[33]) {
    out[0] = (uint8_t)(2 + (pt->y.w[0] & 1));
    u256_to_bytes_be(&pt->x, out + 1);
}
int ec_lift_x(const u256 *x, int odd, ec_pt *o) {
    if (u256_cmp(x, &PQSB_P) >= 0) return 0;
    u256 x3, ysq, y, e;
    u256_mulmod(x, x, &PQSB_P, &x3); u256_mulmod(&x3, x, &PQSB_P, &ysq);
    u256_from_u64(7, &e); u256_addmod(&ysq, &e, &PQSB_P, &ysq);
    /* y = ysq^((P+1)/4) */
    u256 exp = {{0xFFFFFFFFFFFFFFFEULL, 0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL, 0x3FFFFFFFFFFFFFFFULL}};
    /* (P+1)/4 = 0x3fffffffffffffffffffffffffffffffffffffffffffffffffffffffbfffff0c? computed below instead */
    u256 p1; u256_from_u64(1, &e); u256_add(&PQSB_P, &e, &p1); /* P+1, may overflow 256? P+1 < 2^256, ok in 256-bit add with carry dropped? P = 2^256-2^32-977, P+1 fits */
    /* divide by 4: shift right 2 */
    for (int i = 0; i < 4; i++) exp.w[i] = 0;
    { uint64_t carry = 0; for (int i = 3; i >= 0; i--) { uint64_t nc = p1.w[i] & 3; exp.w[i] = (p1.w[i] >> 2) | (carry << 62); carry = nc; } }
    u256_powmod(&ysq, &exp, &PQSB_P, &y);
    u256_mulmod(&y, &y, &PQSB_P, &x3);
    if (!u256_eq(&x3, &ysq)) return 0;
    o->x = *x; o->y = y; o->inf = 0;
    if ((int)(y.w[0] & 1) != odd) { u256_sub(&PQSB_P, &y, &o->y); }
    return 1;
}
int ec_decompress(const uint8_t b[33], ec_pt *o) {
    if (b[0] != 2 && b[0] != 3) return 0;
    u256 x; u256_from_bytes_be(b + 1, &x);
    return ec_lift_x(&x, b[0] == 3, o);
}
int ec_on_curve(const ec_pt *pt) {
    if (pt->inf) return 1;
    u256 l, r, t;
    u256_mulmod(&pt->y, &pt->y, &PQSB_P, &l);
    u256_mulmod(&pt->x, &pt->x, &PQSB_P, &t); u256_mulmod(&t, &pt->x, &PQSB_P, &r);
    u256_from_u64(7, &t); u256_addmod(&r, &t, &PQSB_P, &r);
    return u256_eq(&l, &r);
}
int ec_verify(const ec_pt *pub, const u256 *z, const u256 *r, const u256 *s) {
    if (pub->inf) return 0;
    u256 one; u256_from_u64(1, &one);
    if (u256_cmp(r, &one) < 0 || u256_cmp(r, &PQSB_N) >= 0) return 0;
    if (u256_cmp(s, &one) < 0 || u256_cmp(s, &PQSB_N) >= 0) return 0;
    u256 w, u1, u2, zw, rw;
    u256_invmod(s, &PQSB_N, &w);
    u256 zmod = *z; if (u256_cmp(&zmod, &PQSB_N) >= 0) u256_sub(&zmod, &PQSB_N, &zmod);
    u256_mulmod(&zmod, &w, &PQSB_N, &u1);
    u256_mulmod(r, &w, &PQSB_N, &u2);
    ec_pt p1, p2; ec_mul(&u1, &PQSB_G, &p1); ec_mul(&u2, pub, &p2);
    if (p1.inf || p2.inf) return 0;
    ec_jac j1, j2, sum; j1.x=p1.x; j1.y=p1.y; u256_from_u64(1,&j1.z); j2.x=p2.x; j2.y=p2.y; u256_from_u64(1,&j2.z);
    jac_add(&j1, &j2, &sum);
    ec_pt pt; jac_to_affine(&sum, &pt);
    if (pt.inf) return 0;
    u256 xmod = pt.x; if (u256_cmp(&xmod, &PQSB_N) >= 0) u256_sub(&xmod, &PQSB_N, &xmod);
    (void)zw; (void)rw;
    return u256_eq(&xmod, r);
}
static void rfc6979(const u256 *key, const u256 *z, u256 *k_out) {
    uint8_t x[32], h[32], v[32], kk[32];
    u256_to_bytes_be(key, x);
    u256 zm = *z; if (u256_cmp(&zm, &PQSB_N) >= 0) u256_sub(&zm, &PQSB_N, &zm);
    u256_to_bytes_be(&zm, h);
    memset(v, 0x01, 32); memset(kk, 0x00, 32);
    uint8_t msg[97];
    memcpy(msg, v, 32); msg[32]=0; memcpy(msg+33, x, 32); memcpy(msg+65, h, 32);
    pqsb_hmac_sha256(kk, 32, msg, 97, kk); pqsb_hmac_sha256(kk, 32, v, 32, v);
    memcpy(msg, v, 32); msg[32]=1; memcpy(msg+33, x, 32); memcpy(msg+65, h, 32);
    pqsb_hmac_sha256(kk, 32, msg, 97, kk); pqsb_hmac_sha256(kk, 32, v, 32, v);
    for (;;) {
        pqsb_hmac_sha256(kk, 32, v, 32, v);
        u256 n; u256_from_bytes_be(v, &n);
        u256 one; u256_from_u64(1, &one);
        if (u256_cmp(&n, &one) >= 0 && u256_cmp(&n, &PQSB_N) < 0) { *k_out = n; return; }
        uint8_t m2[33]; memcpy(m2, v, 32); m2[32]=0;
        pqsb_hmac_sha256(kk, 32, m2, 33, kk); pqsb_hmac_sha256(kk, 32, v, 32, v);
    }
}
int ec_sign(const u256 *key, const u256 *z, u256 *r, u256 *s) {
    u256 k, kinv, zmod, t;
    rfc6979(key, z, &k);
    ec_pt pt; ec_mul(&k, &PQSB_G, &pt);
    *r = pt.x; if (u256_cmp(r, &PQSB_N) >= 0) u256_sub(r, &PQSB_N, r);
    if (u256_is_zero(r)) return 0;
    u256_invmod(&k, &PQSB_N, &kinv);
    zmod = *z; if (u256_cmp(&zmod, &PQSB_N) >= 0) u256_sub(&zmod, &PQSB_N, &zmod);
    u256_mulmod(r, key, &PQSB_N, &t); u256_addmod(&zmod, &t, &PQSB_N, &t);
    u256_mulmod(&kinv, &t, &PQSB_N, s);
    if (u256_is_zero(s)) return 0;
    /* low-s */
    u256 half; /* N/2 */
    half.w[0]=0xDFE92F46681B20A0ULL; /* (N-1)/2 */ half.w[1]=0x5D576E7357A4501DULL; half.w[2]=0xFFFFFFFFFFFFFFFFULL; half.w[3]=0x7FFFFFFFFFFFFFFFULL;
    if (u256_cmp(s, &half) > 0) u256_sub(&PQSB_N, s, s);
    return 1;
}
static size_t der_int_len(const u256 *v) {
    uint8_t b[32]; u256_to_bytes_be(v, b);
    int i = 0; while (i < 31 && b[i] == 0) i++;
    int n = 32 - i;
    return (size_t)n + ((b[i] & 0x80) ? 1 : 0);
}
size_t ec_der_len(const u256 *v) { return der_int_len(v); }
static size_t der_int(const u256 *v, uint8_t *out) {
    uint8_t b[32]; u256_to_bytes_be(v, b);
    int i = 0; while (i < 31 && b[i] == 0) i++;
    int n = 32 - i; size_t o = 0;
    if (b[i] & 0x80) out[o++] = 0;
    memcpy(out + o, b + i, n); return o + n;
}
size_t ec_der(const u256 *r, const u256 *s, uint8_t hashtype, uint8_t *out) {
    uint8_t rb[33], sb[33]; size_t lr = der_int(r, rb), ls = der_int(s, sb);
    size_t body = 2 + lr + 2 + ls;
    out[0] = 0x30; out[1] = (uint8_t)body;
    out[2] = 0x02; out[3] = (uint8_t)lr; memcpy(out + 4, rb, lr);
    out[4 + lr] = 0x02; out[5 + lr] = (uint8_t)ls; memcpy(out + 6 + lr, sb, ls);
    out[6 + lr + ls] = hashtype;
    return 7 + lr + ls;
}
int ec_parse_der(const uint8_t *sig, size_t len, u256 *r, u256 *s, uint8_t *hashtype) {
    if (len < 9 || sig[0] != 0x30 || sig[1] != len - 3 || sig[2] != 2) return 0;
    size_t lr = sig[3];
    if (5 + lr >= len) return 0;
    size_t ls = sig[5 + lr];
    if (lr + ls + 7 != len || sig[4 + lr] != 2) return 0;
    const uint8_t *rb = sig + 4, *sb = sig + 6 + lr;
    if (lr == 0 || ls == 0 || (rb[0] & 0x80) || (sb[0] & 0x80)) return 0;
    if (lr > 1 && rb[0] == 0 && !(rb[1] & 0x80)) return 0;
    if (ls > 1 && sb[0] == 0 && !(sb[1] & 0x80)) return 0;
    uint8_t rb32[32] = {0}, sb32[32] = {0};
    size_t rlen = lr > 32 ? 32 : lr, slen = ls > 32 ? 32 : ls;
    /* strip a leading zero byte */
    const uint8_t *rp = rb, *sp = sb; size_t rl = lr, sl = ls;
    if (rl > 1 && rp[0] == 0) { rp++; rl--; }
    if (sl > 1 && sp[0] == 0) { sp++; sl--; }
    if (rl > 32 || sl > 32) return 0;
    memcpy(rb32 + (32 - rl), rp, rl); memcpy(sb32 + (32 - sl), sp, sl);
    (void)rlen; (void)slen;
    u256_from_bytes_be(rb32, r); u256_from_bytes_be(sb32, s);
    if (hashtype) *hashtype = sig[len - 1];
    return 1;
}
