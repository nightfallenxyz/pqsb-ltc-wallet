/* pqsb_lock.c — port of qsb2/p2wsh.py, p2wsh_pins.py, predicate.py,
 * tx.py (BIP 143 + addresses), solver.py (mode-4 job) and model.py.
 * Part 1: helpers, random, script building, lock generation. */
#include "pqsb_lock.h"
#include "pqsb_hash.h"
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

#if defined(__APPLE__)
#include <Security/SecRandom.h>
#endif

int pqsb_random_bytes(uint8_t *out, size_t len) {
#if defined(__APPLE__)
    return SecRandomCopyBytes(kSecRandomDefault, len, out) == 0 ? 0 : -1;
#else
    FILE *f = fopen("/dev/urandom", "rb");
    if (!f) return -1;
    size_t n = fread(out, 1, len, f); fclose(f);
    return n == len ? 0 : -1;
#endif
}

/* ---- script helpers (qsb2/script.py) ---- */
size_t pqsb_push(const uint8_t *data, size_t len, uint8_t *out) {
    if (len == 0) { out[0] = 0x00; return 1; }
    if (len <= 75) { out[0] = (uint8_t)len; memcpy(out + 1, data, len); return 1 + len; }
    if (len <= 255) { out[0] = 0x4c; out[1] = (uint8_t)len; memcpy(out + 2, data, len); return 2 + len; }
    out[0] = 0x4d; out[1] = (uint8_t)len; out[2] = (uint8_t)(len >> 8); memcpy(out + 3, data, len); return 3 + len;
}
static size_t push_num_bytes(int64_t v, uint8_t *out) { /* encode_num */
    if (v == 0) return 0;
    /* Nine bytes, not eight: an 8-byte magnitude whose top bit is
     * set needs a ninth sign byte, and the old tmp[8] wrote it out
     * of bounds. The magnitude is taken in unsigned arithmetic so
     * INT64_MIN does not overflow negating it. */
    uint8_t tmp[9]; int n = 0; uint64_t a = v < 0 ? 0ULL - (uint64_t)v : (uint64_t)v;
    while (a) { tmp[n++] = (uint8_t)a; a >>= 8; }
    if (tmp[n-1] & 0x80) tmp[n++] = v < 0 ? 0x80 : 0;
    else if (v < 0) tmp[n-1] |= 0x80;
    memcpy(out, tmp, n); return n;
}
size_t pqsb_push_num(int v, uint8_t *out) {
    if (v == 0) { out[0] = 0x00; return 1; }
    if (v >= 1 && v <= 16) { out[0] = (uint8_t)(0x50 + v); return 1; }
    uint8_t nb[9]; size_t n = push_num_bytes(v, nb);
    return pqsb_push(nb, n, out);
}
int pqsb_separators_after(const uint8_t *script, size_t len, int *codes, int max_codes) {
    int n = 0; size_t i = 0;
    while (i < len) {
        uint8_t o = script[i]; size_t j = i + 1;
        if (o >= 1 && o <= 0x4b) j += o;
        /* Same bounds-first rule as script_parse_next: the length
         * bytes must be inside the script before they are read. */
        else if (o == 0x4c) { if (i + 1 >= len) return -1; j += 1 + script[i+1]; }
        else if (o == 0x4d) { if (i + 2 >= len) return -1; j += 2 + (script[i+1] | (script[i+2] << 8)); }
        else if (o == 0x4e) { if (i + 4 >= len) return -1; j += 4 + (script[i+1] | (script[i+2]<<8) | (script[i+3]<<16) | ((uint32_t)script[i+4]<<24)); }
        if (j > len) return -1;
        if (o == 0xab && n < max_codes) codes[n++] = (int)j;
        i = j;
    }
    return n;
}
static void put_u32le(uint8_t *o, uint32_t v) { o[0]=(uint8_t)v; o[1]=(uint8_t)(v>>8); o[2]=(uint8_t)(v>>16); o[3]=(uint8_t)(v>>24); }
static void put_u64le(uint8_t *o, uint64_t v) { for (int i=0;i<8;i++) o[i]=(uint8_t)(v>>(8*i)); }
static void put_u32be(uint8_t *o, uint32_t v) { o[0]=(uint8_t)(v>>24); o[1]=(uint8_t)(v>>16); o[2]=(uint8_t)(v>>8); o[3]=(uint8_t)v; }

/* ---- predicate bounds (qsb2/predicate.py) ---- */
static void bounds_for(int D, u256 *a_out, u256 *l_out) {
    int b = D - 28;
    /* a = 1 << (8b-9), L = (1 << (8b-1)) - 1 */
    memset(a_out, 0, sizeof *a_out); memset(l_out, 0, sizeof *l_out);
    int abit = 8*b - 9, lbit = 8*b - 1;
    a_out->w[abit/64] |= 1ULL << (abit % 64);
    for (int i = 0; i < lbit; i++) l_out->w[i/64] |= 1ULL << (i % 64);
}
static const u256 PQSB_K = {{0xDFE92F46681B20A1ULL, 0x5D576E7357A4501DULL, 0xFFFFFFFFFFFFFFFFULL, 0x7FFFFFFFFFFFFFFFULL}}; /* (N+1)/2 */
static const u256 PQSB_KINV = {{2,0,0,0}}; /* K^-1 mod N = 2 */
static u256 PQSB_R; static int pqsb_r_init = 0;
static void pqsb_r_init_fn(void) {
    if (pqsb_r_init) return;
    ec_pt rpt; ec_mul(&PQSB_K, &PQSB_G, &rpt);
    PQSB_R = rpt.x; /* r = X(R) mod N; R.x < P, and r < N by construction (checked in Python) */
    if (u256_cmp(&PQSB_R, &PQSB_N) >= 0) { u256 t; u256_sub(&PQSB_R, &PQSB_N, &t); PQSB_R = t; }
    pqsb_r_init = 1;
}

/* ---- script building (qsb2/p2wsh_pins.py script_of) ---- */
typedef struct { int kind; int idx; } label_t; /* kind: 0 tag, 1 T, 2 A, 3 H, 4 B, 5 idx */
static int label_depth(label_t *below, int nbelow, int top, int pool, int kind, int idx) {
    for (int i = 0; i < nbelow; i++) if (below[i].kind == kind && below[i].idx == idx)
        return top + pool + nbelow - 1 - i;
    return -1;
}
static void label_remove(label_t *below, int *nbelow, int kind, int idx) {
    for (int i = 0; i < *nbelow; i++) if (below[i].kind == kind && below[i].idx == idx) {
        memmove(below + i, below + i + 1, (*nbelow - i - 1) * sizeof(label_t));
        (*nbelow)--; return;
    }
}
static size_t build_script(pqsb_lock *lock, uint8_t *out) {
    int n = lock->n, h = lock->h, k = lock->k;
    uint8_t *s = out;
    for (int j = n; j >= 1; j--) s += pqsb_push(lock->coms[j-1], 20, s);
    label_t below[64]; int nbelow = 0;
    for (int i = h - 1; i >= 0; i--) {
        if (i < k) below[nbelow++] = (label_t){0, i};
        below[nbelow++] = (label_t){1, i}; below[nbelow++] = (label_t){2, i};
        below[nbelow++] = (label_t){3, i}; below[nbelow++] = (label_t){4, i};
        below[nbelow++] = (label_t){5, i};
    }
    int pool = n, top = 0;
    for (int i = 0; i < h; i++) {
        int d;
        if (i < k) { d = label_depth(below, nbelow, top, pool, 5, i); s += pqsb_push_num(d, s); *s++ = 0x79; /* OP_PICK */ }
        else { d = label_depth(below, nbelow, top, pool, 5, i); s += pqsb_push_num(d, s); *s++ = 0x7a; /* OP_ROLL */ label_remove(below, &nbelow, 5, i); }
        *s++ = 0x7a; pool -= 1; top = 1; /* OP_ROLL */
        d = label_depth(below, nbelow, top, pool, 3, i); s += pqsb_push_num(d, s);
        *s++ = 0x79; *s++ = 0xa9; *s++ = 0x88; top = 0; /* OP_PICK OP_HASH160 OP_EQUALVERIFY */
        if (i < k) {
            d = label_depth(below, nbelow, top, pool, 5, i); s += pqsb_push_num(d, s); *s++ = 0x7a; label_remove(below, &nbelow, 5, i);
            if (i) { s += pqsb_push_num(i, s); *s++ = 0x93; /* OP_ADD */ }
            *s++ = 0x7a; pool -= 1; top = 1; /* OP_ROLL */
            d = label_depth(below, nbelow, top, pool, 0, i); s += pqsb_push_num(d, s);
            *s++ = 0x7a; *s++ = 0xa6; *s++ = 0x88; label_remove(below, &nbelow, 0, i); top = 0; /* OP_ROLL OP_RIPEMD160 OP_EQUALVERIFY */
        }
    }
    for (int i = 0; i < pool / 2; i++) *s++ = 0x6d; /* OP_2DROP */
    if (pool % 2) *s++ = 0x75; /* OP_DROP */
    for (int i = 0; i < h; i++) {
        *s++ = 0x78; s += pqsb_push_num(3, s); *s++ = 0x79; *s++ = 0xad; /* OP_OVER 3 OP_PICK OP_CHECKSIGVERIFY */
        s += pqsb_push_num(3, s); *s++ = 0x79; *s++ = 0x82; s += pqsb_push_num(lock->limits[i], s); *s++ = 0x88;
        *s++ = 0x78; *s++ = 0xad; /* OP_OVER OP_CHECKSIGVERIFY */
        *s++ = 0xab; *s++ = 0xad; *s++ = 0xad; /* OP_CODESEPARATOR OP_CHECKSIGVERIFY OP_CHECKSIGVERIFY */
    }
    s += pqsb_push(lock->pub, 33, s);
    *s++ = 0xac; /* OP_CHECKSIG */
    return (size_t)(s - out);
}

static int cmp_u256_key(const void *a, const void *b) {
    const u256 *x = (const u256 *)a, *y = (const u256 *)b; return u256_cmp(x, y);
}
static void lock_build(pqsb_lock *lock) {
    pqsb_r_init_fn();
    /* openings: Sigma_j = der(r, s_j); coms = HASH160(opening); tags = SHA256(opening) */
    for (int j = 0; j < lock->n; j++) {
        uint8_t der[80]; size_t dl = ec_der(&PQSB_R, &lock->s[j], 1, der);
        memcpy(lock->openings[j], der, dl); lock->opening_len[j] = dl;
        pqsb_hash160(der, dl, lock->coms[j]);
        pqsb_sha256(der, dl, lock->tags[j]);
    }
    ec_pt pt; ec_mul(&lock->key, &PQSB_G, &pt); ec_compress(&pt, lock->pub);
    lock->script_len = build_script(lock, lock->script);
    lock->codes[0] = 0;
    int nsep = pqsb_separators_after(lock->script, lock->script_len, lock->codes + 1, lock->h);
    (void)nsep;
    /* sorted signed scalars */
    int t = 0;
    for (int j = 0; j < lock->n; j++) for (int e = 0; e < 2; e++) {
        u256 v = lock->s[j];
        if (e == 1) { u256 tmp; u256_sub(&PQSB_N, &v, &tmp); v = tmp; }
        lock->skeys[t] = v; lock->skey_j[t] = j; lock->skey_e[t] = e ? -1 : 1; t++;
    }
    /* sort by value, keeping (j,e) attached: simple insertion sort (158 entries) */
    for (int i = 1; i < t; i++) {
        u256 kv = lock->skeys[i]; int kj = lock->skey_j[i], ke = lock->skey_e[i], m = i - 1;
        while (m >= 0 && u256_cmp(&lock->skeys[m], &kv) > 0) {
            lock->skeys[m+1] = lock->skeys[m]; lock->skey_j[m+1] = lock->skey_j[m]; lock->skey_e[m+1] = lock->skey_e[m]; m--;
        }
        lock->skeys[m+1] = kv; lock->skey_j[m+1] = kj; lock->skey_e[m+1] = ke;
    }
    lock->skey_n = t;
    (void)cmp_u256_key;
}

static int lock_check_setup(pqsb_lock *lock) {
    int Lmax = 0; for (int i = 0; i < lock->h; i++) if (lock->limits[i] > Lmax) Lmax = lock->limits[i];
    u256 a, L; bounds_for(Lmax, &a, &L);
    u256 half; /* (N-1)/2 */
    { u256 one; u256_from_u64(1, &one); u256 t; u256_sub(&PQSB_N, &one, &t); half.w[0]=t.w[0]>>1; /* (N-1)/2 via shift */
      uint64_t carry = 0; for (int i = 3; i >= 0; i--) { uint64_t nc = t.w[i] & 1; half.w[i] = (t.w[i] >> 1) | (carry << 63); carry = nc; } }
    for (int j = 0; j < lock->n; j++) {
        if (u256_cmp(&lock->s[j], &L) <= 0 || u256_cmp(&lock->s[j], &half) > 0) return 0;
    }
    for (int i = 0; i < lock->n; i++) for (int j = i + 1; j < lock->n; j++)
        if (memcmp(lock->coms[i], lock->coms[j], 20) == 0) return 0;
    /* signed scalars pairwise > 2L apart (sorted signed list) */
    for (int i = 0; i < lock->skey_n; i++) {
        int j = (i + 1) % lock->skey_n;
        u256 gap;
        if (j > i) u256_sub(&lock->skeys[j], &lock->skeys[i], &gap);
        else { u256 t; u256_add(&lock->skeys[0], &PQSB_N, &t); /* wrap gap: keys[0]+N-keys[last] */ u256_sub(&t, &lock->skeys[i], &gap); }
        u256 twoL; u256_add(&L, &L, &twoL);
        if (u256_cmp(&gap, &twoL) <= 0) return 0;
    }
    return 1;
}

int pqsb_lock_from_scalars(pqsb_lock *lock, const u256 *scalars, int n,
                           const u256 *key, const int *limits, int h, int pins) {
    memset(lock, 0, sizeof *lock);
    lock->n = n; lock->h = h; lock->k = pins;
    for (int i = 0; i < h; i++) lock->limits[i] = limits[i];
    for (int j = 0; j < n; j++) lock->s[j] = scalars[j];
    lock->key = *key;
    lock_build(lock);
    return 1;
}

int pqsb_lock_generate(pqsb_lock *lock, const int *limits, int h, int n, int pins) {
    memset(lock, 0, sizeof *lock);
    lock->n = n; lock->h = h; lock->k = pins;
    for (int i = 0; i < h; i++) lock->limits[i] = limits[i];
    int Lmax = limits[0]; for (int i = 1; i < h; i++) if (limits[i] > Lmax) Lmax = limits[i];
    u256 a, L; bounds_for(Lmax, &a, &L);
    /* lo = L+1, hi = (N-1)/2 - L, width = (hi-lo+1)/n, spread = width-2L-1.
     * All in u256; hi-lo+1 fits because hi < N/2. */
    u256 one; u256_from_u64(1, &one);
    u256 lo; u256_add(&L, &one, &lo);
    u256 half; { u256 t; u256_sub(&PQSB_N, &one, &t); uint64_t carry=0; for (int i=3;i>=0;i--){ uint64_t nc=t.w[i]&1; half.w[i]=(t.w[i]>>1)|(carry<<63); carry=nc; } }
    u256 hi; u256_sub(&half, &L, &hi);
    u256 range; u256_sub(&hi, &lo, &range); u256_add(&range, &one, &range); /* hi-lo+1 */
    /* width = range / n (n small): divide by repeated subtraction via bit long division */
    u256 width; memset(&width, 0, sizeof width);
    { u256 rem = range; u256 dv; u256_from_u64((uint64_t)n, &dv);
      /* long division by a small int */
      uint64_t rem64 = 0;
      for (int i = 3; i >= 0; i--) {
          unsigned __int128 cur = ((unsigned __int128)rem64 << 64) | rem.w[i];
          uint64_t q = (uint64_t)(cur / (uint64_t)n);
          rem64 = (uint64_t)(cur % (uint64_t)n);
          width.w[i] = q; rem.w[i] = 0;
      }
      (void)rem; (void)dv;
    }
    u256 spread; { u256 twoL; u256_add(&L, &L, &twoL); u256_sub(&width, &twoL, &spread); u256_sub(&spread, &one, &spread); }
    /* cells shuffled */
    int cells[PQSB_MAX_N]; for (int i = 0; i < n; i++) cells[i] = i;
    for (int i = n - 1; i > 0; i--) {
        uint8_t rb[8]; if (pqsb_random_bytes(rb, 8) != 0) return 0;
        uint64_t v = 0; for (int j = 0; j < 8; j++) v = (v << 8) | rb[j];
        int j = (int)(v % (uint64_t)(i + 1));
        int tmp = cells[i]; cells[i] = cells[j]; cells[j] = tmp;
    }
    for (int j = 0; j < n; j++) {
        /* scalar = lo + cell*width + randbelow(spread) */
        uint8_t rb[32];
        u256 r; /* randbelow(spread): rejection-sample 256 bits < spread */
        for (;;) {
            if (pqsb_random_bytes(rb, 32) != 0) return 0;
            u256_from_bytes_be(rb, &r);
            if (u256_cmp(&r, &spread) < 0) break;
        }
        u256 cellw; /* cell*width: multiply small int by u256 */
        { uint64_t cw = (uint64_t)cells[j]; unsigned __int128 carry = 0;
          for (int i = 0; i < 4; i++) { unsigned __int128 cur = (unsigned __int128)width.w[i] * cw + carry; cellw.w[i] = (uint64_t)cur; carry = cur >> 64; } }
        u256 sc; u256_add(&lo, &cellw, &sc); u256_add(&sc, &r, &sc);
        lock->s[j] = sc;
    }
    /* ordinary key: 1 + randbelow(N-1) */
    for (;;) {
        uint8_t rb[32]; if (pqsb_random_bytes(rb, 32) != 0) return 0;
        u256 k; u256_from_bytes_be(rb, &k);
        u256 nm1; u256_sub(&PQSB_N, &one, &nm1);
        if (!u256_is_zero(&k) && u256_cmp(&k, &nm1) < 0) { u256_add(&k, &one, &lock->key); break; }
    }
    lock_build(lock);
    if (!lock_check_setup(lock)) return 0;
    return 1;
}

int pqsb_lock_check_script(const pqsb_lock *lock, const uint8_t *script, size_t len) {
    return len == lock->script_len && memcmp(script, lock->script, len) == 0;
}

void pqsb_lock_wipe(pqsb_lock *lock) {
    volatile uint8_t *p = (volatile uint8_t *)lock;
    for (size_t i = 0; i < sizeof *lock; i++) p[i] = 0;
}

/* ---- Part 2: transactions, BIP 143, addresses ---- */
static size_t varint(uint64_t n, uint8_t *out) {
    if (n < 0xfd) { out[0] = (uint8_t)n; return 1; }
    if (n <= 0xffff) { out[0]=0xfd; out[1]=(uint8_t)n; out[2]=(uint8_t)(n>>8); return 3; }
    if (n <= 0xffffffffULL) { out[0]=0xfe; put_u32le(out+1,(uint32_t)n); return 5; }
    out[0]=0xff; put_u64le(out+1,n); return 9;
}
static size_t outpoint_bytes(const pqsb_input *in, uint8_t *out) {
    for (int i = 0; i < 32; i++) out[i] = in->txid[31-i];
    put_u32le(out+32, in->vout); return 36;
}
static size_t outputs_bytes(const pqsb_tx *tx, uint8_t *out) {
    uint8_t *p = out;
    for (int i = 0; i < tx->n_outputs; i++) {
        put_u64le(p, (uint64_t)tx->outputs[i].value); p += 8;
        p += varint(tx->outputs[i].script_len, p);
        memcpy(p, tx->outputs[i].script, tx->outputs[i].script_len); p += tx->outputs[i].script_len;
    }
    return (size_t)(p - out);
}
void pqsb_tx_serialize(const pqsb_tx *tx, const uint8_t **witness, const size_t *wit_lens,
                       int wit_count, int with_witness, uint8_t *out, size_t *out_len) {
    /* Non-witness serialization (used for the txid). Witness serialization
     * is pqsb_tx_serialize_wit below; the witness/lens arguments are kept
     * for API compatibility and ignored here. */
    (void)witness; (void)wit_lens; (void)wit_count; (void)with_witness;
    uint8_t *p = out;
    put_u32le(p, (uint32_t)tx->version); p += 4;
    p += varint(tx->n_inputs, p);
    for (int i = 0; i < tx->n_inputs; i++) {
        p += outpoint_bytes(&tx->inputs[i], p);
        *p++ = 0;
        put_u32le(p, tx->inputs[i].sequence); p += 4;
    }
    p += varint(tx->n_outputs, p);
    p += outputs_bytes(tx, p);
    put_u32le(p, tx->locktime); p += 4;
    *out_len = (size_t)(p - out);
}
/* The serialize above handles witness via a separate helper below, because
 * the witness is an array of items, not a blob. */
size_t pqsb_tx_serialize_wit(const pqsb_tx *tx, const uint8_t **items, const size_t *item_lens,
                             int n_items, uint8_t *out, size_t out_cap) {
    /* Bounded: the old signature took no capacity and wrote past the
     * end of the caller's buffer if the witness ever grew past it —
     * a heap overflow in the signing step, which runs right where
     * the Dec 6 crash happened (freeze at solve completion, then
     * the app dies instead of showing Sent). A real spend is ~4 KB
     * against the app's 8 KB buffer, so this never fires on a valid
     * spend; an oversized one now returns 0 and the caller fails
     * the sign instead of corrupting memory. */
    uint8_t *p = out;
    uint8_t *end = out + out_cap;
#define SER_ROOM(n) do { if ((size_t)(end - p) < (size_t)(n)) return 0; } while (0)
    SER_ROOM(4); put_u32le(p, (uint32_t)tx->version); p += 4;
    SER_ROOM(2); *p++ = 0; *p++ = 1;
    SER_ROOM(9); p += varint(tx->n_inputs, p);
    for (int i = 0; i < tx->n_inputs; i++) {
        SER_ROOM(41); p += outpoint_bytes(&tx->inputs[i], p);
        SER_ROOM(5); *p++ = 0; put_u32le(p, tx->inputs[i].sequence); p += 4;
    }
    SER_ROOM(9); p += varint(tx->n_outputs, p);
    for (int i = 0; i < tx->n_outputs; i++) {
        SER_ROOM(8 + 9 + tx->outputs[i].script_len);
        put_u64le(p, (uint64_t)tx->outputs[i].value); p += 8;
        p += varint(tx->outputs[i].script_len, p);
        memcpy(p, tx->outputs[i].script, tx->outputs[i].script_len); p += tx->outputs[i].script_len;
    }
    SER_ROOM(9); p += varint(n_items, p);
    for (int i = 0; i < n_items; i++) {
        SER_ROOM(9 + item_lens[i]);
        p += varint(item_lens[i], p); memcpy(p, items[i], item_lens[i]); p += item_lens[i];
    }
    SER_ROOM(4); put_u32le(p, tx->locktime); p += 4;
#undef SER_ROOM
    return (size_t)(p - out);
}
void pqsb_tx_txid(const pqsb_tx *tx, uint8_t out[32]) {
    uint8_t buf[4096]; size_t n;
    pqsb_tx_serialize(tx, NULL, NULL, 0, 0, buf, &n);
    uint8_t h[32]; pqsb_sha256d(buf, n, h);
    for (int i = 0; i < 32; i++) out[i] = h[31-i];
}
void pqsb_bip143_digest(const pqsb_tx *tx, int index, const uint8_t *script_code,
                        size_t code_len, int64_t amount, u256 *digest_out) {
    uint8_t prevouts[2048], seqs[2048], outs[2048];
    uint8_t *p = prevouts;
    for (int i = 0; i < tx->n_inputs; i++) p += outpoint_bytes(&tx->inputs[i], p);
    uint8_t h_prev[32], h_seq[32], h_out[32];
    pqsb_sha256d(prevouts, (size_t)(p - prevouts), h_prev);
    p = seqs;
    for (int i = 0; i < tx->n_inputs; i++) { put_u32le(p, tx->inputs[i].sequence); p += 4; }
    pqsb_sha256d(seqs, (size_t)(p - seqs), h_seq);
    size_t on = outputs_bytes(tx, outs);
    pqsb_sha256d(outs, on, h_out);
    /* preimage */
    uint8_t pre[4096]; p = pre;
    put_u32le(p, (uint32_t)tx->version); p += 4;
    memcpy(p, h_prev, 32); p += 32; memcpy(p, h_seq, 32); p += 32;
    p += outpoint_bytes(&tx->inputs[index], p);
    p += varint(code_len, p); memcpy(p, script_code, code_len); p += code_len;
    put_u64le(p, (uint64_t)amount); p += 8;
    put_u32le(p, tx->inputs[index].sequence); p += 4;
    memcpy(p, h_out, 32); p += 32;
    put_u32le(p, tx->locktime); p += 4;
    put_u32le(p, 1); p += 4; /* SIGHASH_ALL */
    uint8_t h[32]; pqsb_sha256d(pre, (size_t)(p - pre), h);
    u256_from_bytes_be(h, digest_out);
}

/* ---- addresses ---- */
static const char *B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
static const char *BECH32_CS = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
static uint32_t bech_polymod(const int *values, int n) {
    uint32_t chk = 1;
    static const uint32_t GEN[5] = {0x3b6a57b2,0x26508e6d,0x1ea119fa,0x3d4233dd,0x2a1462b3};
    for (int i = 0; i < n; i++) {
        int top = chk >> 25;
        chk = (chk & 0x1ffffff) << 5 ^ (uint32_t)values[i];
        for (int j = 0; j < 5; j++) if ((top >> j) & 1) chk ^= GEN[j];
    }
    return chk;
}
static int bech_bits(const uint8_t *data, size_t dlen, int from, int to, int pad, uint8_t *out, size_t *olen) {
    uint32_t acc = 0; int bits = 0; size_t n = 0; int maxv = (1 << to) - 1;
    for (size_t i = 0; i < dlen; i++) {
        acc = (acc << from) | data[i]; bits += from;
        while (bits >= to) { bits -= to; out[n++] = (uint8_t)((acc >> bits) & maxv); }
    }
    if (pad && bits) out[n++] = (uint8_t)((acc << (to - bits)) & maxv);
    else if (!pad && (bits >= from || ((acc << (to - bits)) & maxv))) return 0;
    *olen = n; return 1;
}
int pqsb_p2wsh_address(const char *network, const uint8_t *script, size_t script_len,
                       char *out, size_t out_size) {
    const char *hrp = strcmp(network, "main") == 0 ? "ltc" : strcmp(network, "test") == 0 ? "tltc" : "rltc";
    uint8_t prog[32]; pqsb_sha256(script, script_len, prog);
    uint8_t data5[64]; size_t n5 = 0;
    if (!bech_bits(prog, 32, 8, 5, 1, data5 + 1, &n5)) return 0;
    data5[0] = 0; n5 += 1;
    int vals[128]; int nv = 0;
    for (const char *c = hrp; *c; c++) vals[nv++] = (*c >> 5);
    vals[nv++] = 0;
    for (const char *c = hrp; *c; c++) vals[nv++] = (*c & 31);
    for (size_t i = 0; i < n5; i++) vals[nv++] = data5[i];
    for (int i = 0; i < 6; i++) vals[nv++] = 0;
    uint32_t mod = bech_polymod(vals, nv) ^ 1;
    size_t pos = 0;
    size_t hl = strlen(hrp);
    if (out_size < hl + 1 + n5 + 6 + 1) return 0;
    memcpy(out, hrp, hl); pos = hl; out[pos++] = '1';
    for (size_t i = 0; i < n5; i++) out[pos++] = BECH32_CS[data5[i]];
    for (int i = 0; i < 6; i++) out[pos++] = BECH32_CS[(mod >> (5 * (5 - i))) & 31];
    out[pos] = 0; return 1;
}
int pqsb_script_of_address(const char *addr, const char *network, uint8_t *out, size_t *out_len) {
    const char *hrp = strcmp(network, "main") == 0 ? "ltc" : strcmp(network, "test") == 0 ? "tltc" : "rltc";
    size_t alen = strlen(addr);
    if (alen < 8 || alen > 90 || !out || !out_len) return 0;
    /* bech32 / bech32m (BIP 173 / BIP 350). The checksum constant
     * distinguishes them: polymod 1 is bech32, for witness version 0
     * only; 0x2bc830a3 is bech32m, for versions 1..16 only. A version-0
     * address with a bech32m checksum (or vice versa) is invalid.
     * The witness program is 2..40 bytes, and 20 or 32 bytes for v0.
     * The data part must hold at least the version byte + 6 checksum
     * chars: without that guard, n5-7 underflows (size_t) and
     * bech_bits reads out of bounds. */
    const char *sep = strrchr(addr, '1');
    if (sep && (size_t)(sep - addr) == strlen(hrp) && strncmp(addr, hrp, strlen(hrp)) == 0) {
        size_t ndata = strlen(sep + 1);
        if (ndata < 7 || ndata > 90) return 0;
        int vals[128]; int nv = 0;
        for (const char *c = hrp; *c; c++) vals[nv++] = (*c >> 5);
        vals[nv++] = 0;
        for (const char *c = hrp; *c; c++) vals[nv++] = (*c & 31);
        uint8_t data5[128]; size_t n5 = 0;
        for (const char *c = sep + 1; *c; c++) {
            const char *f = strchr(BECH32_CS, *c);
            if (!f) return 0;
            if (n5 >= sizeof data5) return 0;
            data5[n5++] = (uint8_t)(f - BECH32_CS); vals[nv++] = (int)(f - BECH32_CS);
            if (nv >= 128) return 0;
        }
        uint32_t mod = bech_polymod(vals, nv);
        if (mod != 1 && mod != 0x2bc830a3) return 0;
        int version = data5[0];
        if (version < 0 || version > 16) return 0;
        /* bech32 (1) goes with v0 only; bech32m (0x2bc830a3) with v1+. */
        if ((version == 0) != (mod == 1)) return 0;
        uint8_t prog[40]; size_t plen = 0;
        if (!bech_bits(data5 + 1, n5 - 7, 5, 8, 0, prog, &plen)) return 0;
        if (plen < 2 || plen > 40) return 0;
        if (version == 0 && plen != 20 && plen != 32) return 0;
        out[0] = version == 0 ? 0x00 : (uint8_t)(0x50 + version);
        out[1] = (uint8_t)plen; memcpy(out + 2, prog, plen); *out_len = 2 + plen;
        (void)alen; return 1;
    }
    /* base58 */
    if (alen > 35) return 0;
    uint8_t raw[25]; memset(raw, 0, sizeof raw);
    /* decode base58 into 25 bytes big-endian via repeated multiply */
    uint8_t big[32]; size_t blen = 0;
    for (const char *c = addr; *c; c++) {
        const char *f = strchr(B58, *c); if (!f) return 0;
        int v = (int)(f - B58); int carry = v;
        for (size_t i = 0; i < blen; i++) { int t = big[i] * 58 + carry; big[i] = (uint8_t)t; carry = t >> 8; }
        while (carry) { if (blen >= sizeof big) return 0; big[blen++] = (uint8_t)carry; carry >>= 8; }
    }
    int zeros = 0; while (addr[zeros] == '1') zeros++;
    if (blen + (size_t)zeros > 25) return 0;
    memset(raw, 0, 25);
    for (size_t i = 0; i < blen; i++) raw[24 - i] = big[i];
    uint8_t chk[32]; pqsb_sha256d(raw, 21, chk);
    if (memcmp(chk, raw + 21, 4) != 0) return 0;
    uint8_t ver = raw[0];
    uint8_t p2pkh = strcmp(network, "main") == 0 ? 0x30 : 0x6f;
    uint8_t p2sh = strcmp(network, "main") == 0 ? 0x32 : 0x3a;
    if (ver == p2pkh) { out[0]=0x76; out[1]=0xa9; out[2]=0x14; memcpy(out+3, raw+1, 20); out[23]=0x88; out[24]=0xac; *out_len=25; return 1; }
    if (ver == p2sh) { out[0]=0xa9; out[1]=0x14; memcpy(out+2, raw+1, 20); out[22]=0x87; *out_len=23; return 1; }
    return 0;
}

/* ---- predicate (qsb2/predicate.py) ---- */
int pqsb_sign_of(const u256 *z0, const u256 *z1, const u256 *s, int D) {
    u256 a, L; bounds_for(D, &a, &L);
    u256 d, t, u, nt;
    u256_submod(z0, z1, &PQSB_N, &d); u256_mulmod(&d, &PQSB_KINV, &PQSB_N, &d);
    for (int ei = 0; ei < 2; ei++) {
        int e = ei == 0 ? 1 : -1;
        if (e == 1) u256_addmod(&d, s, &PQSB_N, &t);
        else u256_submod(&d, s, &PQSB_N, &t);
        /* u = min(t, N-t) */
        u256_sub(&PQSB_N, &t, &nt);
        u = u256_cmp(&t, &nt) <= 0 ? t : nt;
        if (u256_cmp(&u, &a) >= 0 && u256_cmp(&u, &L) <= 0) return e;
    }
    return 0;
}
int pqsb_items(const u256 *z0, const u256 *z1, const u256 *s, int e,
               uint8_t *t_out, size_t *t_len, uint8_t *a_out, uint8_t *b_out) {
    pqsb_r_init_fn();
    u256 d, t, c, av, bv, rinv, tmp;
    u256_submod(z0, z1, &PQSB_N, &d); u256_mulmod(&d, &PQSB_KINV, &PQSB_N, &d);
    if (e == 1) u256_addmod(&d, s, &PQSB_N, &t);
    else u256_submod(&d, s, &PQSB_N, &t);
    /* c = e*s*K mod N */
    u256 es; if (e == 1) es = *s; else u256_sub(&PQSB_N, s, &es);
    u256_mulmod(&es, &PQSB_K, &PQSB_N, &c);
    u256_invmod(&PQSB_R, &PQSB_N, &rinv);
    /* a = (c - z1) * RINV ; b = (-c - z0) * RINV */
    u256_submod(&c, z1, &PQSB_N, &tmp); u256_mulmod(&tmp, &rinv, &PQSB_N, &av);
    u256_sub(&PQSB_N, &c, &tmp); u256_submod(&tmp, z0, &PQSB_N, &tmp); u256_mulmod(&tmp, &rinv, &PQSB_N, &bv);
    if (u256_is_zero(&av) || u256_is_zero(&bv)) return 0;
    /* T = der(r, min(t, N-t)) */
    u256 nt, u; u256_sub(&PQSB_N, &t, &nt); u = u256_cmp(&t, &nt) <= 0 ? t : nt;
    *t_len = ec_der(&PQSB_R, &u, 1, t_out);
    ec_pt pa, pb; ec_mul(&av, &PQSB_G, &pa); ec_mul(&bv, &PQSB_G, &pb);
    ec_compress(&pa, a_out); ec_compress(&pb, b_out);
    return 1;
}

/* ---- search / try_tx (qsb2/p2wsh.py + p2wsh_pins.py) ---- */
int pqsb_assign_search(const pqsb_lock *, int (*)[8], int (*)[8], int *, int *, int *, int *, int);
extern int pqsb_assign_depth;
static void lock_digests(const pqsb_lock *lock, const pqsb_tx *tx, int64_t amount, u256 *dig) {
    for (int i = 0; i <= lock->h; i++)
        pqsb_bip143_digest(tx, 0, lock->script + lock->codes[i], lock->script_len - lock->codes[i], amount, &dig[i]);
}
/* candidates for one position, in the order matches() returns them */
static int position_candidates(const pqsb_lock *lock, const u256 *z0, const u256 *z1, int D,
                               int *cand_j, int *cand_e, int max_cand) {
    u256 d; u256_submod(z0, z1, &PQSB_N, &d); u256_mulmod(&d, &PQSB_KINV, &PQSB_N, &d);
    u256 nd; if (u256_is_zero(&d)) u256_from_u64(0, &nd); else u256_sub(&PQSB_N, &d, &nd);
    /* bisect_left(skeys, nd) */
    int lo = 0, hi = lock->skey_n;
    while (lo < hi) { int mid = (lo + hi) / 2; if (u256_cmp(&lock->skeys[mid], &nd) < 0) lo = mid + 1; else hi = mid; }
    int idxs[4] = {lo - 1, lo, 0, lock->skey_n - 1};
    int n = 0;
    for (int q = 0; q < 4; q++) {
        int t = idxs[q];
        if (t < 0 || t >= lock->skey_n) continue;
        int j = lock->skey_j[t], e = lock->skey_e[t];
        if (pqsb_sign_of(z0, z1, &lock->s[j], D) == e) {
            int dup = 0; for (int k = 0; k < n; k++) if (cand_j[k] == j && cand_e[k] == e) dup = 1;
            if (!dup && n < max_cand) { cand_j[n] = j; cand_e[n] = e; n++; }
        }
    }
    return n;
}
static int picks_for(const pqsb_lock *lock, const int *entries, int *idx_out, int *tags_out) {
    int pool[PQSB_MAX_N]; int np = lock->n;
    for (int i = 0; i < np; i++) pool[i] = i;
    for (int i = 0; i < lock->h; i++) {
        int e = entries[i], at = -1;
        for (int j = 0; j < np; j++) if (pool[j] == e) { at = j; break; }
        if (at < 0) return 0;
        idx_out[i] = at;
        memmove(pool + at, pool + at + 1, (np - at - 1) * sizeof(int)); np--;
        if (i < lock->k) {
            if (at + i >= np) return 0;
            int tag_entry = pool[at + i];
            for (int q = i + 1; q < lock->h; q++) if (entries[q] == tag_entry) return 0;
            tags_out[i] = tag_entry;
            memmove(pool + at + i, pool + at + i + 1, (np - at - i - 1) * sizeof(int)); np--;
        }
    }
    return 1;
}
/* arrangements() — exact port of p2wsh_pins.arrangements, with memoisation
 * on (used, shown) bitmasks over entries (n <= 79 fits in two uint64s). */
typedef struct { uint64_t used[2], shown[2]; int val; int done; } memo_ent;
static int arrangements_rec(const pqsb_lock *lock, const int *gates, const int *tags,
                            uint64_t used0, uint64_t used1, uint64_t sh0, uint64_t sh1,
                            memo_ent *memo, int *nmemo) {
    int used_n = __builtin_popcountll(used0) + __builtin_popcountll(used1);
    if (used_n == lock->k) {
        int f = 1; for (int i = 2; i <= lock->h - lock->k; i++) f *= i;
        return f;
    }
    for (int i = 0; i < *nmemo; i++)
        if (memo[i].used[0]==used0 && memo[i].used[1]==used1 && memo[i].shown[0]==sh0 && memo[i].shown[1]==sh1)
            return memo[i].val;
    int total = 0;
    for (int gi = 0; gi < lock->h; gi++) {
        int g = gates[gi];
        if ((g < 64 ? (used0 >> g) & 1 : (used1 >> (g - 64)) & 1)) continue;
        int at = g + 1, skip = used_n;
        for (;;) {
            if (at >= lock->n) break;
            int in_gone = (at < 64 ? ((used0|sh0) >> at) & 1 : ((used1|sh1) >> (at-64)) & 1);
            if (!in_gone && skip == 0) break;
            if (!in_gone) skip--;
            at++;
        }
        if (at >= lock->n) continue;
        int in_tags = 0; for (int q = 0; q < lock->k; q++) if (tags[q] == at) in_tags = 1;
        int in_shown = (at < 64 ? (sh0 >> at) & 1 : (sh1 >> (at-64)) & 1);
        if (!in_tags || in_shown) continue;
        uint64_t nu0 = used0, nu1 = used1, ns0 = sh0, ns1 = sh1;
        if (g < 64) nu0 |= 1ULL << g; else nu1 |= 1ULL << (g - 64);
        if (at < 64) ns0 |= 1ULL << at; else ns1 |= 1ULL << (at - 64);
        total += arrangements_rec(lock, gates, tags, nu0, nu1, ns0, ns1, memo, nmemo);
    }
    if (*nmemo < 4096) { memo[*nmemo].used[0]=used0; memo[*nmemo].used[1]=used1; memo[*nmemo].shown[0]=sh0; memo[*nmemo].shown[1]=sh1; memo[*nmemo].val=total; memo[*nmemo].done=1; (*nmemo)++; }
    return total;
}
static int arrangements_of(const pqsb_lock *lock, const int *gates, const int *tags) {
    memo_ent *memo = (memo_ent *)calloc(4096, sizeof(memo_ent));
    if (!memo) return 1 << 20; /* out of memory: fail closed, do not accept */
    int nmemo = 0;
    int r = arrangements_rec(lock, gates, tags, 0, 0, 0, 0, memo, &nmemo);
    free(memo);
    return r;
}
int pqsb_try_tx(const pqsb_lock *lock, const pqsb_tx *tx, int64_t amount,
                int sol_j[PQSB_MAX_H], int sol_e[PQSB_MAX_H]) {
    u256 dig[PQSB_MAX_H + 1]; lock_digests(lock, tx, amount, dig);
    int cand_j[PQSB_MAX_H][8], cand_e[PQSB_MAX_H][8], cand_n[PQSB_MAX_H];
    int order[PQSB_MAX_H];
    for (int i = 0; i < lock->h; i++) order[i] = i;
    /* sort positions by D ascending (insertion sort) */
    for (int i = 1; i < lock->h; i++) { int v = order[i], m = i - 1; while (m >= 0 && lock->limits[order[m]] > lock->limits[v]) { order[m+1] = order[m]; m--; } order[m+1] = v; }
    for (int i = 0; i < lock->h; i++) {
        cand_n[i] = position_candidates(lock, &dig[i+1], &dig[i], lock->limits[i], cand_j[i], cand_e[i], 8);
        if (!cand_n[i]) return 0;
    }
    /* assign() walks positions in `order` order; sol_j/sol_e are per-position. */
    int cutoff = 1; for (int i = 2; i <= lock->h - lock->k; i++) cutoff *= i;
    return pqsb_assign_search(lock, cand_j, cand_e, cand_n, order, sol_j, sol_e, cutoff);
}
int pqsb_assign_search(const pqsb_lock *lock, int cand_j[][8], int cand_e[][8], int cand_n[],
                       int order[], int *sol_j, int *sol_e, int cutoff) {
    /* depth-first over order[depth]; sol_j/sol_e are per-position. */
    static int used[PQSB_MAX_N];
    /* This function is re-entrant only via its own recursion; `used` must be
     * reset by the caller on entry (depth 0). Use a file-scope depth counter. */
    extern int pqsb_assign_depth;
    if (pqsb_assign_depth == 0) memset(used, 0, sizeof used);
    if (pqsb_assign_depth == lock->h) {
        int idx[PQSB_MAX_H], tags[PQSB_MAX_H];
        if (!picks_for(lock, sol_j, idx, tags)) return 0;
        return arrangements_of(lock, sol_j, tags) <= cutoff;
    }
    int i = order[pqsb_assign_depth];
    for (int q = 0; q < cand_n[i]; q++) {
        int j = cand_j[i][q];
        if (used[j]) continue;
        used[j] = 1; sol_j[i] = j; sol_e[i] = cand_e[i][q];
        pqsb_assign_depth++;
        int ok = pqsb_assign_search(lock, cand_j, cand_e, cand_n, order, sol_j, sol_e, cutoff);
        pqsb_assign_depth--;
        if (ok) return 1;
        used[j] = 0;
    }
    return 0;
}
int pqsb_assign_depth = 0;
int pqsb_items_ok(const pqsb_lock *lock, const pqsb_tx *tx, int64_t amount,
                  const int *sol_j, const int *sol_e) {
    u256 dig[PQSB_MAX_H + 1]; lock_digests(lock, tx, amount, dig);
    for (int i = 0; i < lock->h; i++) {
        uint8_t t[80], a[33], b[33]; size_t tl;
        if (!pqsb_items(&dig[i+1], &dig[i], &lock->s[sol_j[i]], sol_e[i], t, &tl, a, b)) return 0;
        if (pqsb_sign_of(&dig[i+1], &dig[i], &lock->s[sol_j[i]], lock->limits[i]) != sol_e[i]) return 0;
    }
    return 1;
}
int pqsb_witness(const pqsb_lock *lock, const pqsb_tx *tx, int64_t amount,
                 const int *sol_j, const int *sol_e,
                 uint8_t *buf, size_t buf_len, size_t *item_lens, int max_items) {
    u256 dig[PQSB_MAX_H + 1]; lock_digests(lock, tx, amount, dig);
    int idx[PQSB_MAX_H], tags[PQSB_MAX_H];
    if (!picks_for(lock, sol_j, idx, tags)) return -1;
    int arr = arrangements_of(lock, sol_j, tags);
    int cutoff = 1; for (int i = 2; i <= lock->h - lock->k; i++) cutoff *= i;
    if (arr > cutoff) return -1;
    /* Build groups in reverse position order; item 0 is the ordinary signature.
     * Items are written straight into `buf` (the script item alone is
     * 1,985 bytes, so no fixed 128-byte slots). */
    size_t off = 0; int n = 0;
    u256 r, s; if (!ec_sign(&lock->key, &dig[lock->h], &r, &s)) return -1;
    { uint8_t der[80]; size_t dl = ec_der(&r, &s, 1, der);
      if (off + dl > buf_len || n >= max_items) return -1;
      memcpy(buf + off, der, dl); item_lens[n++] = dl; off += dl; }
    for (int ii = lock->h - 1; ii >= 0; ii--) {
        uint8_t tt[80], a[33], b[33]; size_t tl;
        if (!pqsb_items(&dig[ii+1], &dig[ii], &lock->s[sol_j[ii]], sol_e[ii], tt, &tl, a, b)) return -1;
        if (ii < lock->k) {
            if (off + 32 > buf_len || n >= max_items) return -1;
            memcpy(buf + off, lock->tags[tags[ii]], 32); item_lens[n++] = 32; off += 32;
        }
        if (off + tl + 33 + lock->opening_len[sol_j[ii]] + 33 + 8 > buf_len || n + 5 > max_items) return -1;
        memcpy(buf + off, tt, tl); item_lens[n++] = tl; off += tl;
        memcpy(buf + off, a, 33); item_lens[n++] = 33; off += 33;
        memcpy(buf + off, lock->openings[sol_j[ii]], lock->opening_len[sol_j[ii]]);
        item_lens[n++] = lock->opening_len[sol_j[ii]]; off += lock->opening_len[sol_j[ii]];
        memcpy(buf + off, b, 33); item_lens[n++] = 33; off += 33;
        uint8_t nb[9]; size_t nl = push_num_bytes(idx[ii], nb);
        memcpy(buf + off, nb, nl); item_lens[n++] = nl; off += nl;
    }
    if (off + lock->script_len > buf_len || n >= max_items) return -1;
    memcpy(buf + off, lock->script, lock->script_len); item_lens[n++] = lock->script_len; off += lock->script_len;
    return n;
}

/* ---- Part 3: solver job (qsb2/solver.py) and model (qsb2/model.py) ---- */
static void put_limbs(uint8_t *out, const u256 *v) {
    for (int i = 0; i < 4; i++) put_u64le(out + 8*i, v->w[i]);
}
/* _compress from solver.py: state after `rounds` rounds of one block. */
static void compress_partial(const uint32_t *mid, const uint8_t *block, int rounds, uint32_t out[8]) {
    /* qsb2/solver.py _compress: working variables after `rounds` rounds,
     * with NO feed-forward add. */
    pqsb_sha256_rounds_nofeed(mid, block, rounds, out);
}
static size_t digest_block(const pqsb_tx *tx, const uint8_t *script_code, size_t code_len,
                           int64_t amount, uint8_t *out) {
    /* Build the BIP 143 preimage for this script code, then cut it like
     * solver.py _digest_block: cut = (len(pre)-8)//64*64, mid = midstate of
     * pre[:cut], at = len(pre)-8-cut. */
    /* Rebuild preimage bytes (same construction as pqsb_bip143_digest). */
    uint8_t prevouts[2048], seqs[2048], outs[2048];
    uint8_t *p = prevouts;
    for (int i = 0; i < tx->n_inputs; i++) p += outpoint_bytes(&tx->inputs[i], p);
    uint8_t h_prev[32], h_seq[32], h_out[32];
    pqsb_sha256d(prevouts, (size_t)(p - prevouts), h_prev);
    p = seqs; for (int i = 0; i < tx->n_inputs; i++) { put_u32le(p, tx->inputs[i].sequence); p += 4; }
    pqsb_sha256d(seqs, (size_t)(p - seqs), h_seq);
    size_t on = outputs_bytes(tx, outs); pqsb_sha256d(outs, on, h_out);
    uint8_t pre[4096]; p = pre;
    put_u32le(p, (uint32_t)tx->version); p += 4;
    memcpy(p, h_prev, 32); p += 32; memcpy(p, h_seq, 32); p += 32;
    p += outpoint_bytes(&tx->inputs[0], p);
    p += varint(code_len, p); memcpy(p, script_code, code_len); p += code_len;
    put_u64le(p, (uint64_t)amount); p += 8;
    put_u32le(p, tx->inputs[0].sequence); p += 4;
    memcpy(p, h_out, 32); p += 32;
    put_u32le(p, tx->locktime); p += 4;
    put_u32le(p, 1); p += 4;
    size_t pre_len = (size_t)(p - pre);
    size_t cut = (pre_len - 8) / 64 * 64;
    uint32_t mid[8]; pqsb_sha256_midstate(pre, cut, mid);
    int at = (int)(pre_len - 8 - cut);
    uint32_t comp[8]; compress_partial(mid, pre + cut, at / 4, comp);
    uint8_t *o = out;
    for (int i = 0; i < 8; i++) put_u32le(o + 4*i, mid[i]); o += 32;
    put_u64le(o, pre_len); o += 8;
    put_u32le(o, (uint32_t)(pre_len - cut)); o += 4;
    put_u32le(o, (uint32_t)at); o += 4;
    for (int i = 0; i < 8; i++) put_u32le(o + 4*i, comp[i]); o += 32;
    memcpy(o, pre + cut, pre_len - cut); o += pre_len - cut;
    return (size_t)(o - out);
}
size_t pqsb_job(const pqsb_lock *lock, const pqsb_tx *tx, int64_t amount,
                uint32_t start, uint64_t count, uint8_t *out, size_t out_size) {
    uint8_t *o = out;
    (void)out_size;
    memcpy(o, "QSBJOB3\0", 8); o += 8;
    put_u32le(o, 4); o += 4; put_u32le(o, 1); o += 4; put_u32le(o, 0); o += 4; put_u32le(o, 1); o += 4;
    memset(o, 0, 200); o += 200;
    put_u32le(o, (uint32_t)lock->h); o += 4; put_u32le(o, start); o += 4; put_u64le(o, count); o += 8;
    put_u32le(o, (uint32_t)lock->n); o += 4; put_u32le(o, 1 | 4 | 8); o += 4;
    for (int j = 0; j < lock->n; j++) { put_limbs(o, &lock->s[j]); o += 32; }
    put_limbs(o, &PQSB_KINV); o += 32;
    /* targets: sorted (v%N, j) for v in (s, -s) — lock->skeys already sorted by value */
    put_u32le(o, (uint32_t)lock->skey_n); o += 4;
    for (int t = 0; t < lock->skey_n; t++) {
        put_limbs(o, &lock->skeys[t]); o += 32;
        put_u32le(o, (uint32_t)lock->skey_j[t]); o += 4;
    }
    put_u32le(o, (uint32_t)(lock->h + 1)); o += 4;
    /* positions in order of increasing D */
    int order[PQSB_MAX_H];
    for (int i = 0; i < lock->h; i++) order[i] = i;
    for (int i = 1; i < lock->h; i++) { int v = order[i], m = i - 1; while (m >= 0 && lock->limits[order[m]] > lock->limits[v]) { order[m+1] = order[m]; m--; } order[m+1] = v; }
    for (int q = 0; q < lock->h; q++) {
        int i = order[q];
        u256 a, L; bounds_for(lock->limits[i], &a, &L);
        u256 lm1; u256_from_u64(1, &a); /* a-1: a is a power of two, so a-1 is all lower bits set */
        /* a-1 computed directly: a is 1<<(8b-9), so a-1 = (1<<(8b-9))-1 */
        memset(&lm1, 0, sizeof lm1);
        int abit = 8 * (lock->limits[i] - 28) - 9;
        for (int b = 0; b < abit; b++) lm1.w[b/64] |= 1ULL << (b % 64);
        put_limbs(o, &L); o += 32;
        put_limbs(o, &lm1); o += 32;
        put_u32le(o, (uint32_t)i); o += 4; put_u32le(o, (uint32_t)(i + 1)); o += 4;
    }
    for (int i = 0; i <= lock->h; i++)
        o += digest_block(tx, lock->script + lock->codes[i], lock->script_len - lock->codes[i], amount, o);
    return (size_t)(o - out);
}

/* ---- model (qsb2/model.py, BIP 143, legacy=False) ---- */
typedef struct { const uint8_t *data; size_t len; } item_t;
static int decode_num(const uint8_t *b, size_t len, int64_t *out) {
    /* Script numbers are at most 9 bytes: 8 bytes of magnitude plus
     * a sign byte (INT64_MIN is the 9-byte case). Longer items are
     * not numbers the model can use — fail instead of shifting a
     * 64-bit value by 8*len (undefined for len > 8) and reading
     * garbage. A 9-byte item is only a number if its last byte is a
     * pure sign byte (0x00/0x80) and the magnitude fits in int64.
     * Callers must check the return and fail the run. */
    if (len == 0) { *out = 0; return 1; }
    if (len > 9) { *out = 0; return 0; }
    uint64_t v = 0; size_t mlen = len <= 8 ? len : 8;
    for (size_t i = 0; i < mlen; i++) v |= (uint64_t)b[i] << (8 * i);
    if (len <= 8) {
        uint64_t top = 1ULL << (8 * len - 1);
        *out = (v & top) ? -(int64_t)(v ^ top) : (int64_t)v;
        return 1;
    }
    /* len == 9: bytes 0..7 are the magnitude, byte 8 is the sign. */
    if ((b[8] & 0x7f) != 0) { *out = 0; return 0; }
    if (b[8] & 0x80) {
        if (v > (1ULL << 63)) { *out = 0; return 0; }
        if (v == (1ULL << 63)) { *out = INT64_MIN; return 1; }
        *out = -(int64_t)v; return 1;
    }
    if (v > (uint64_t)INT64_MAX) { *out = 0; return 0; }
    *out = (int64_t)v; return 1;
}
static int script_parse_next(const uint8_t *script, size_t len, size_t *pos, uint8_t *op, size_t *item_len) {
    if (*pos >= len) return 0;
    uint8_t o = script[*pos]; size_t j = *pos + 1;
    if (o >= 1 && o <= 0x4b) j += o;
    /* PUSHDATA length bytes must be inside the script before they
     * are read: the old code read script[*pos+1..4] first and only
     * then checked j > len, so a truncated push read past the end
     * of the script buffer. */
    else if (o == 0x4c) { if (*pos + 1 >= len) return -1; j += 1 + script[*pos + 1]; }
    else if (o == 0x4d) { if (*pos + 2 >= len) return -1; j += 2 + (script[*pos+1] | (script[*pos+2] << 8)); }
    else if (o == 0x4e) { if (*pos + 4 >= len) return -1; j += 4 + (script[*pos+1] | (script[*pos+2]<<8) | (script[*pos+3]<<16) | ((uint32_t)script[*pos+4]<<24)); }
    if (j > len) return -1;
    *op = o; *item_len = j - *pos; return 1;
}
static const uint8_t *push_value(const uint8_t *item, size_t item_len, uint8_t op, size_t *vlen) {
    if (op == 0x00) { *vlen = 0; return item + 1; }
    if (op <= 0x4b) { *vlen = op; return item + 1; }
    if (op == 0x4c) { *vlen = item[1]; return item + 2; }
    if (op == 0x4d) { *vlen = item[1] | (item[2] << 8); return item + 3; }
    if (op == 0x4f) { static const uint8_t neg1 = 0x81; *vlen = 1; return &neg1; }
    if (op >= 0x51 && op <= 0x60) { static uint8_t one; one = (uint8_t)(op - 0x50); *vlen = 1; return &one; }
    *vlen = 0; return NULL;
}
int pqsb_model_run(const uint8_t *script, size_t script_len,
                   const uint8_t **stack_in, const size_t *stack_lens, int stack_n,
                   const pqsb_tx *tx, int index, int64_t amount, char *why, size_t why_len) {
    /* Stack items are copied (max 1000 items, each <= 520 bytes except the script itself). */
    static uint8_t stack_buf[1000][520];
    static size_t stack_len[1000];
    int sp = 0;
    /* Every push below must check the stack bound FIRST: the old code
     * checked `sp > 1000` only after the push branch, so a push at a
     * full stack wrote past stack_buf (a 520 KB static) and crashed
     * the process. A real PQSB script peaks at ~131 items, so this
     * never fires on a valid spend — but a malformed witness or a
     * future script shape must fail cleanly with "over 1000 stack
     * items", never corrupt memory. */
#define MODEL_PUSH_GUARD() do { \
        if (sp >= 1000) { snprintf(why, why_len, "over 1000 stack items"); return 0; } \
    } while (0)
    for (int i = 0; i < stack_n; i++) {
        if (stack_lens[i] > 520) { snprintf(why, why_len, "stack item over 520 bytes"); return 0; }
        MODEL_PUSH_GUARD();
        memcpy(stack_buf[sp], stack_in[i], stack_lens[i]); stack_len[sp] = stack_lens[i]; sp++;
    }
    size_t at = 0, begin = 0; int ops = 0;
    while (at < script_len) {
        uint8_t op; size_t ilen; int r = script_parse_next(script, script_len, &at, &op, &ilen);
        if (r <= 0) { snprintf(why, why_len, "bad push at byte %zu", at); return 0; }
        size_t here = at; at += ilen;
        if (op > 0x60) { ops++; if (ops > 201) { snprintf(why, why_len, "over 201 operations"); return 0; } }
        size_t vlen = 0; const uint8_t *val = push_value(script + here, ilen, op, &vlen);
        if (val) {
            if (vlen > 520) { snprintf(why, why_len, "push over 520 bytes"); return 0; }
            MODEL_PUSH_GUARD();
            memcpy(stack_buf[sp], val, vlen); stack_len[sp] = vlen; sp++;
            continue;
        }
        switch (op) {
        case 0x75: /* DROP */ if (!sp) goto stack_out; sp--; break;
        case 0x6d: /* 2DROP */ if (sp < 2) goto stack_out; sp -= 2; break;
        case 0x76: /* DUP */ if (!sp) goto stack_out; MODEL_PUSH_GUARD(); memcpy(stack_buf[sp], stack_buf[sp-1], stack_len[sp-1]); stack_len[sp] = stack_len[sp-1]; sp++; break;
        case 0x78: /* OVER */ if (sp < 2) goto stack_out; MODEL_PUSH_GUARD(); memcpy(stack_buf[sp], stack_buf[sp-2], stack_len[sp-2]); stack_len[sp] = stack_len[sp-2]; sp++; break;
        case 0x79: case 0x7a: { /* PICK / ROLL */
            if (!sp) goto stack_out;
            int64_t n; if (!decode_num(stack_buf[sp-1], stack_len[sp-1], &n)) { snprintf(why, why_len, "PICK/ROLL index is not a number at byte %zu", here); return 0; } sp--;
            if (n < 0 || n >= sp) { snprintf(why, why_len, "PICK/ROLL out of range at byte %zu", here); return 0; }
            if (op == 0x79) { MODEL_PUSH_GUARD(); memcpy(stack_buf[sp], stack_buf[sp-1-n], stack_len[sp-1-n]); stack_len[sp] = stack_len[sp-1-n]; sp++; }
            else { uint8_t tmp[520]; size_t tl = stack_len[sp-1-n]; memcpy(tmp, stack_buf[sp-1-n], tl);
                   for (int64_t k = 0; k < n; k++) {
                       memcpy(stack_buf[sp-1-n+k], stack_buf[sp-n+k], stack_len[sp-n+k]);
                       stack_len[sp-1-n+k] = stack_len[sp-n+k];
                   }
                   memcpy(stack_buf[sp-1], tmp, tl); stack_len[sp-1] = tl; }
            break; }
        case 0x82: { /* SIZE */
            if (!sp) goto stack_out;
            uint8_t nb[9]; size_t nl = push_num_bytes((int64_t)stack_len[sp-1], nb);
            MODEL_PUSH_GUARD();
            memcpy(stack_buf[sp], nb, nl); stack_len[sp] = nl; sp++; break; }
        case 0x88: { /* EQUALVERIFY */
            if (sp < 2) goto stack_out;
            if (stack_len[sp-1] != stack_len[sp-2] || memcmp(stack_buf[sp-1], stack_buf[sp-2], stack_len[sp-1]) != 0) {
                snprintf(why, why_len, "OP_EQUALVERIFY at byte %zu", here); return 0; }
            sp -= 2; break; }
        case 0x93: { /* ADD */
            if (sp < 2) goto stack_out;
            int64_t a, b; if (!decode_num(stack_buf[sp-2], stack_len[sp-2], &a) || !decode_num(stack_buf[sp-1], stack_len[sp-1], &b)) { snprintf(why, why_len, "ADD operand is not a number at byte %zu", here); return 0; }
            /* a + b can overflow int64 (both operands are decoded
             * from up to 8-byte stack items): fail the run instead
             * of invoking signed-overflow UB and pushing garbage. */
            if ((b > 0 && a > INT64_MAX - b) || (b < 0 && a < INT64_MIN - b)) { snprintf(why, why_len, "ADD overflow at byte %zu", here); return 0; }
            sp -= 2; uint8_t nb[9]; size_t nl = push_num_bytes(a + b, nb);
            MODEL_PUSH_GUARD();
            memcpy(stack_buf[sp], nb, nl); stack_len[sp] = nl; sp++; break; }
        case 0xa9: { /* HASH160 */
            if (!sp) goto stack_out;
            uint8_t h[20]; pqsb_hash160(stack_buf[sp-1], stack_len[sp-1], h);
            memcpy(stack_buf[sp-1], h, 20); stack_len[sp-1] = 20; break; }
        case 0xa6: { /* RIPEMD160 */
            if (!sp) goto stack_out;
            uint8_t h[20]; pqsb_ripemd160(stack_buf[sp-1], stack_len[sp-1], h);
            memcpy(stack_buf[sp-1], h, 20); stack_len[sp-1] = 20; break; }
        case 0xab: begin = at; break; /* CODESEPARATOR */
        case 0xac: case 0xad: { /* CHECKSIG / CHECKSIGVERIFY */
            if (sp < 2) goto stack_out;
            const uint8_t *pub = stack_buf[sp-1]; size_t pub_len = stack_len[sp-1];
            const uint8_t *sig = stack_buf[sp-2]; size_t sig_len = stack_len[sp-2];
            sp -= 2;
            int ok = 0;
            if (sig_len && pub_len == 33) {
                u256 r, s; uint8_t ht = 0;
                if (ec_parse_der(sig, sig_len, &r, &s, &ht) && ht == 1) {
                    ec_pt pt; if (ec_decompress(pub, &pt)) {
                        u256 z; pqsb_bip143_digest(tx, index, script + begin, script_len - begin, amount, &z);
                        u256 s_low = s; /* low-s: model takes min(s, N-s) */
                        u256 half; half.w[0]=0xDFE92F46681B20A0ULL; /* (N-1)/2 */ half.w[1]=0x5D576E7357A4501DULL; half.w[2]=0xFFFFFFFFFFFFFFFFULL; half.w[3]=0x7FFFFFFFFFFFFFFFULL;
                        if (u256_cmp(&s, &half) > 0) u256_sub(&PQSB_N, &s, &s_low);
                        ok = ec_verify(&pt, &z, &r, &s_low);
                    }
                } else if (sig_len == 0) ok = 0;
                else { snprintf(why, why_len, "a signature not in strict DER, OP_CHECKSIG at byte %zu", here); return 0; }
            }
            if (op == 0xad) {
                if (!ok) { snprintf(why, why_len, "OP_CHECKSIGVERIFY at byte %zu", here); return 0; }
            } else {
                MODEL_PUSH_GUARD();
                stack_buf[sp][0] = ok ? 1 : 0; stack_len[sp] = ok ? 1 : 0; sp++;
            }
            break; }
        default:
            snprintf(why, why_len, "opcode %02x not modelled", op); return 0;
        }
        continue;
    stack_out:
        snprintf(why, why_len, "the stack ran out"); return 0;
    }
    if (!sp) { snprintf(why, why_len, "false at the end"); return 0; }
    int64_t top; if (!decode_num(stack_buf[sp-1], stack_len[sp-1], &top)) { snprintf(why, why_len, "final stack item is not a number"); return 0; }
    if (top == 0) { snprintf(why, why_len, "false at the end"); return 0; }
    if (sp != 1) { snprintf(why, why_len, "more than one item left"); return 0; }
    snprintf(why, why_len, "accepted");
    return 1;
}
int pqsb_relay_rules(const uint8_t **witness, const size_t *wit_lens, int wit_n,
                     char *why, size_t why_len) {
    if (wit_n < 1) { snprintf(why, why_len, "no witness"); return 0; }
    if (wit_lens[wit_n-1] > 3600) { snprintf(why, why_len, "witness script over 3600 bytes"); return 0; }
    if (wit_n - 1 > 100) { snprintf(why, why_len, "over 100 witness items"); return 0; }
    for (int i = 0; i < wit_n - 1; i++) if (wit_lens[i] > 80) { snprintf(why, why_len, "a witness item over 80 bytes"); return 0; }
    (void)witness;
    snprintf(why, why_len, "all hold");
    return 1;
}
