/* cpu_wide.h: the searches of search.cu on a CPU, several tries at a time. CPU builds only: search.cu includes this
 * file when host_shim.h has defined QSB_CPU_WIDE, so neither the CUDA build nor the Metal build reads it.
 *
 * A GPU thread is one try, and host_shim.h runs the kernels that way. A CPU core does better with a vector of tries:
 * the same SHA-256 rounds on L tries at once, one try a lane of a vector register (16 lanes with AVX-512, 8 with AVX2,
 * 4 otherwise). The code here does the hashing of modes 4, 7 and 8 that way, and it only filters: a try is handed to
 * the kernel of search.cu, which decides and reports the hit as it always did, whenever the top 16 bits of the value
 * its lookup starts from fall where a scalar could lie. So the hits are the kernels' own.
 *
 * Modes 4 and 7. The two digests of the first position (mode 4) or of component 0 (mode 7) for L consecutive locktimes
 * or sequence numbers.
 *
 * Mode 8. A worker walks its ranks in order. For the subsets that share their first t - 1 deletions it hashes the
 * message with those deletions once, block by block (one state a block). A try, the last deletion at entry x, starts
 * from the state in front of the block with that deletion. That block is the same for every subset with its last
 * deletion at x unless an earlier deletion lies in it too, so its schedule is made once a job (`last`), and L
 * neighbouring x take it in one go. From the next block on, the message is the same for every subset of the job at
 * the same offset: the tries wait in a bucket for their block index, and a full bucket runs to the end of the
 * preimage as one vector, every lane on the same schedule (full_kw and post_kw of the job).
 *
 * --lanes N sets the width, N lanes at most: 16, 8 or 4 lanes of a vector, the widest this CPU has; 1, the same walk
 * with one try at a time through sha256_compress and sha256_compress_kw (the SHA-256 instructions, in the builds that
 * have them); 0, the kernels as a GPU runs them, one GPU thread after another, as before this file. Without --lanes
 * see wide_setup.
 */
#ifndef QSB_CPU_WIDE_H
#define QSB_CPU_WIDE_H

/* The vector helpers are always inlined into a function compiled for their width, so the calling convention of a
 * wide vector, which the compiler warns about where the templates are instantiated, is never used. */
#pragma GCC diagnostic ignored "-Wpsabi"

#define QSB_INL static inline __attribute__((always_inline))
#define QSB_MINL inline __attribute__((always_inline))
#define QSB_NOINL __attribute__((noinline))

/* ============================================================ the test in front of the lookup */

/* bits: the top 16 bits of the values x within `bound` of a key, modulo n, as a set. A lookup passes only if x lies
 * within a window of a key, and every window is at most `bound` wide on either side: x outside this set cannot pass.
 * near: that set with the neighbours of each member, for the test from the top words alone (wide_near). */
typedef struct { uint64_t bits[1024], near[1024]; } WideFilter;

static void wide_filter_mark(WideFilter *f, uint32_t a, uint32_t b) {
    for (uint32_t v = a; v <= b; v++) f->bits[v >> 6] |= 1ULL << (v & 63);
}

static void wide_filter_near(WideFilter *f) {
    for (int i = 0; i < 1024; i++) {
        uint64_t b = f->bits[i], lo = f->bits[(i + 1023) & 1023], hi = f->bits[(i + 1) & 1023];
        f->near[i] = b | (b << 1) | (lo >> 63) | (b >> 1) | (hi << 63);
    }
}

static void wide_filter_build(WideFilter *f, const uint64_t (*keys)[4], int nk, const uint64_t bound[4]) {
    const uint64_t MN[4] = {0xBFD25E8CD0364141ULL, 0xBAAEDCE6AF48A03BULL, 0xFFFFFFFFFFFFFFFEULL, 0xFFFFFFFFFFFFFFFFULL};
    const uint64_t Z[4] = {0, 0, 0, 0};
    memset(f, 0, sizeof *f);
    int all = (bound[3] >> 62) != 0;             /* windows of a quarter of the group or more: no try is left out */
    for (int k = 0; k < nk; k++) all |= le256(MN, keys[k]);
    if (all) { memset(f, 0xff, sizeof *f); return; }
    for (int k = 0; k < nk; k++) {
        uint64_t lo[4], hi[4], nb[4];
        submod_n(lo, keys[k], bound);            /* key - bound */
        submod_n(nb, Z, bound);
        submod_n(hi, keys[k], nb);               /* key + bound */
        uint32_t a = (uint32_t)(lo[3] >> 48), b = (uint32_t)(hi[3] >> 48);
        if (le256(lo, hi)) wide_filter_mark(f, a, b);
        else { wide_filter_mark(f, a, 0xffff); wide_filter_mark(f, 0, b); }   /* the window wraps around n */
    }
    wide_filter_near(f);
}

QSB_INL uint64_t wide_sbb(uint64_t a, uint64_t b, uint64_t *borrow) {
    uint64_t t, u;
    uint64_t c1 = __builtin_sub_overflow(a, b, &t), c2 = __builtin_sub_overflow(t, *borrow, &u);
    *borrow = c1 | c2;
    return u;
}

QSB_INL uint64_t wide_adc(uint64_t a, uint64_t b, uint64_t *carry) {
    uint64_t t, u;
    uint64_t c1 = __builtin_add_overflow(a, b, &t), c2 = __builtin_add_overflow(t, *carry, &u);
    *carry = c1 | c2;
    return u;
}

/* a mod n for a below 2^256: one subtraction, since 2^256 is below 2 n. */
QSB_INL void wide_reduce(uint64_t r[4], const uint64_t a[4]) {
    const uint64_t MN[4] = {0xBFD25E8CD0364141ULL, 0xBAAEDCE6AF48A03BULL, 0xFFFFFFFFFFFFFFFEULL, 0xFFFFFFFFFFFFFFFFULL};
    uint64_t t[4], borrow = 0;
    for (int i = 0; i < 4; i++) t[i] = wide_sbb(a[i], MN[i], &borrow);
    for (int i = 0; i < 4; i++) r[i] = borrow ? a[i] : t[i];
}

/* The top 16 bits of 2 (a - b) mod n, for a and b below n: the value the lookups of search.cu start from (x of
 * key_lookup with a = z1 and b = z0; `base` of pool_candidate with a = Y and b = X). */
QSB_INL uint32_t wide_double_diff_top(const uint64_t a[4], const uint64_t b[4]) {
    const uint64_t MN[4] = {0xBFD25E8CD0364141ULL, 0xBAAEDCE6AF48A03BULL, 0xFFFFFFFFFFFFFFFEULL, 0xFFFFFFFFFFFFFFFFULL};
    uint64_t d[4], t[4], s[4], borrow = 0, carry = 0;
    for (int i = 0; i < 4; i++) d[i] = wide_sbb(a[i], b[i], &borrow);
    const uint64_t add = borrow ? ~0ULL : 0;                 /* a < b: a - b + n */
    for (int i = 0; i < 4; i++) d[i] = wide_adc(d[i], MN[i] & add, &carry);
    const uint64_t top = d[3] >> 63;                         /* 2 d = 2^256 top + t */
    t[0] = d[0] << 1;
    for (int i = 1; i < 4; i++) t[i] = (d[i] << 1) | (d[i - 1] >> 63);
    borrow = 0;
    for (int i = 0; i < 4; i++) s[i] = wide_sbb(t[i], MN[i], &borrow);
    return (uint32_t)(((top | !borrow) ? s[3] : t[3]) >> 48);   /* 2 d at or above n: less n */
}

QSB_INL int wide_filter_has(const WideFilter *f, uint32_t top) {
    return (int)((f->bits[top >> 6] >> (top & 63)) & 1);
}

/* The same test from the top 32 bits a0 and b0 of two digests a and b alone, for all but a few tries in a thousand:
 * 0 only if 2 (a - b) mod n is outside the set. With a and b below n, the top 32 bits of a - b mod n are a0 - b0
 * less 0, 1 or 2 (a borrow from the lower bits; n added, which is 2^256 less a number below 2^129), and doubling
 * modulo n gives twice that plus 0, 1 or 2. So the top 16 bits of the result are those of 2 (a0 - b0) or one next to
 * them, and `near` holds every member's neighbours. A digest at or above n has all 32 top bits set: passed on. */
QSB_INL int wide_near(const WideFilter *f, uint32_t a0, uint32_t b0) {
    uint32_t top = ((a0 - b0) >> 15) & 0xffff;
    return (int)((f->near[top >> 6] >> (top & 63)) & 1) | (a0 == 0xffffffffu) | (b0 == 0xffffffffu);
}

/* A digest's 8 words as the number search.cu makes of them. */
QSB_INL void wide_limbs(uint64_t z[4], const uint32_t zs[8]) {
    for (int i = 0; i < 4; i++) z[i] = ((uint64_t)zs[6 - 2 * i] << 32) | zs[7 - 2 * i];
}

/* ============================================================ SHA-256 on L tries at once */

/* Out of line, so that the compiler leaves the vector registers clean in front of code that is not VEX-coded. */
QSB_NOINL static void wide_compress1(uint32_t s[8], const uint32_t *m) { sha256_compress(s, m); }

static const uint32_t WIDE_IV[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};

/* The block of mode 4's and mode 7's digests as gate_digest builds it: the job's 32 words with the locktime or
 * sequence number written in. */
QSB_INL void wide_gate_words(const DevJob *j, int g, int d, uint32_t lock, uint32_t w[32]) {
    int nb = (int)j->g_blocks[g][d], at = (int)j->g_lock[g][d];
    uint32_t x = ((lock & 0xff) << 24) | ((lock & 0xff00) << 8) | ((lock >> 8) & 0xff00) | (lock >> 24);
    int wi = at >> 2, sh = 8 * (at & 3);
    for (int i = 0; i < 32; i++) {
        uint32_t v = i < 16 * nb ? j->g_w[g][d][i] : 0;
        if (i == wi) v |= x >> sh;
        if (sh && i == wi + 1) v |= x << (32 - sh);
        w[i] = v;
    }
}

/* One try a lane, each through the compression functions of the build. */
struct WideOne {
    enum { LANES = 8 };
    struct St {
        uint32_t s[LANES][8];
        QSB_MINL void set(int l, const uint32_t x[8]) { for (int i = 0; i < 8; i++) s[l][i] = x[i]; }
        QSB_MINL void get(int l, uint32_t x[8]) const { for (int i = 0; i < 8; i++) x[i] = s[l][i]; }
        QSB_MINL uint32_t top(int l) const { return s[l][0]; }
    };
    /* n blocks that every lane shares, from their schedules: four lanes at once where the build has the SHA-256
     * instructions (sha256_compress_kw_x4) */
    QSB_INL void kw(St &st, const uint32_t (*kw)[64], uint32_t n) {
#ifdef QSB_SHA_KW_X4
        for (int l = 0; l < LANES; l += 4) sha256_compress_kw_x4(st.s + l, kw, n);
#else
        for (int l = 0; l < LANES; l++)
            for (uint32_t b = 0; b < n; b++) sha256_compress_kw(st.s[l], kw[b]);
#endif
    }
    /* one block a lane from its own schedule: lane l takes row x0 + l */
    QSB_INL void kw_each(St &st, const uint32_t *rows, const uint32_t *, size_t, uint32_t x0) {
        for (int l = 0; l < LANES; l++) sha256_compress_kw(st.s[l], rows + 64 * (size_t)(x0 + l));
    }
    /* the second SHA-256 of a digest */
    QSB_INL void finish(const St &in, St &out) {
        for (int l = 0; l < LANES; l++) {
            uint32_t w[16];
            for (int i = 0; i < 8; i++) w[i] = in.s[l][i];
            w[8] = 0x80000000;
            for (int i = 9; i < 15; i++) w[i] = 0;
            w[15] = 256;
            for (int i = 0; i < 8; i++) out.s[l][i] = WIDE_IV[i];
            sha256_compress(out.s[l], w);
        }
    }
    /* digest d of gate g for the locktimes lock0, lock0 + 1, ..: both hashes, not reduced. kw2: the schedule of the
     * digest's second block where it has one that no locktime reaches, else NULL */
    QSB_INL void digest(const DevJob *j, int g, int d, const uint32_t *kw2, uint32_t lock0, St &out) {
        St mid;
        for (int l = 0; l < LANES; l++) {
            uint32_t w[32];
            wide_gate_words(j, g, d, lock0 + (uint32_t)l, w);
            sha256_compress_from(mid.s[l], j->g_mid[g][d], j->g_pre[g][d], (int)j->g_skip[g][d], w);
            if (kw2) sha256_compress_kw(mid.s[l], kw2);
            else if (j->g_blocks[g][d] == 2) sha256_compress(mid.s[l], w + 16);
        }
        finish(mid, out);
    }
};

/* The vector types of a width: V, and U to load and store it at any address. No helper takes or returns a vector by
 * value: a compiler may refuse that outside a function compiled for the width. */
template <int L> struct WideLane;
template <> struct WideLane<4> {
    typedef uint32_t V __attribute__((vector_size(16)));
    typedef uint32_t U __attribute__((vector_size(16), aligned(4), may_alias));
};
template <> struct WideLane<8> {
    typedef uint32_t V __attribute__((vector_size(32)));
    typedef uint32_t U __attribute__((vector_size(32), aligned(4), may_alias));
};
template <> struct WideLane<16> {
    typedef uint32_t V __attribute__((vector_size(64)));
    typedef uint32_t U __attribute__((vector_size(64), aligned(4), may_alias));
};
#define WIDE_LD(p) ((V)(*(const U *)(p)))
#define WIDE_ST(p, v) (*(U *)(p) = (U)(v))

/* One round and one schedule step on vectors: the formulas of shared.h. */
#define WIDE_ROUND(kw) do {                                                                       \
        V t1_ = h + ROR32(e ^ ROR32(e, 5) ^ ROR32(e, 19), 6) + (g ^ (e & (f ^ g))) + (kw);          \
        V t2_ = ROR32(a ^ ROR32(a, 11) ^ ROR32(a, 20), 2) + ((a & b) | (c & (a | b)));             \
        h = g; g = f; f = e; e = d + t1_; d = c; c = b; b = a; a = t1_ + t2_;                      \
    } while (0)
#define WIDE_SCHEDULE(w, i) do {                                                                  \
        V w15_ = w[((i) + 1) & 15], w2_ = w[((i) + 14) & 15];                                     \
        w[(i) & 15] += (ROR32(w15_, 7) ^ ROR32(w15_, 18) ^ (w15_ >> 3)) + w[((i) + 9) & 15]        \
                     + (ROR32(w2_, 17) ^ ROR32(w2_, 19) ^ (w2_ >> 10));                           \
    } while (0)

/* L tries a vector: lane l of word i of a state is w[i][l]. */
template <int L> struct WideVec {
    enum { LANES = L };
    typedef typename WideLane<L>::V V;
    typedef typename WideLane<L>::U U;
    struct St {
        alignas(64) uint32_t w[8][L];
        QSB_MINL void set(int l, const uint32_t x[8]) { for (int i = 0; i < 8; i++) w[i][l] = x[i]; }
        QSB_MINL void get(int l, uint32_t x[8]) const { for (int i = 0; i < 8; i++) x[i] = w[i][l]; }
        QSB_MINL uint32_t top(int l) const { return w[0][l]; }
    };
    /* Every lane set to x. Written as a loop, which g++ 13 turns into one broadcast; from a vector expression
     * (a vector of zeros plus x, or a shuffle of x) it sets the 16 lanes one by one. */
    QSB_INL void dup(V &v, uint32_t x) {
        alignas(64) uint32_t t[L];
        for (int l = 0; l < L; l++) t[l] = x;
        v = WIDE_LD(t);
    }

    QSB_INL void kw(St &st, const uint32_t (*kw)[64], uint32_t n) {
        V s0 = WIDE_LD(st.w[0]), s1 = WIDE_LD(st.w[1]), s2 = WIDE_LD(st.w[2]), s3 = WIDE_LD(st.w[3]);
        V s4 = WIDE_LD(st.w[4]), s5 = WIDE_LD(st.w[5]), s6 = WIDE_LD(st.w[6]), s7 = WIDE_LD(st.w[7]);
        for (uint32_t blk = 0; blk < n; blk++) {
            const uint32_t *k = kw[blk];
            V a = s0, b = s1, c = s2, d = s3, e = s4, f = s5, g = s6, h = s7;
            QSB_UNROLL
            for (int i = 0; i < 64; i++) WIDE_ROUND(k[i]);
            s0 += a; s1 += b; s2 += c; s3 += d; s4 += e; s5 += f; s6 += g; s7 += h;
        }
        WIDE_ST(st.w[0], s0); WIDE_ST(st.w[1], s1); WIDE_ST(st.w[2], s2); WIDE_ST(st.w[3], s3);
        WIDE_ST(st.w[4], s4); WIDE_ST(st.w[5], s5); WIDE_ST(st.w[6], s6); WIDE_ST(st.w[7], s7);
    }
    /* one block that every lane shares, from its schedule */
    QSB_INL void kw_v(V s[8], const uint32_t *k) {
        V a = s[0], b = s[1], c = s[2], d = s[3], e = s[4], f = s[5], g = s[6], h = s[7];
        QSB_UNROLL
        for (int i = 0; i < 64; i++) WIDE_ROUND(k[i]);
        s[0] += a; s[1] += b; s[2] += c; s[3] += d; s[4] += e; s[5] += f; s[6] += g; s[7] += h;
    }
    /* cols[i * stride + x]: K + W of round i for the lane that takes row x */
    QSB_INL void kw_each(St &st, const uint32_t *, const uint32_t *cols, size_t stride, uint32_t x0) {
        V a = WIDE_LD(st.w[0]), b = WIDE_LD(st.w[1]), c = WIDE_LD(st.w[2]), d = WIDE_LD(st.w[3]);
        V e = WIDE_LD(st.w[4]), f = WIDE_LD(st.w[5]), g = WIDE_LD(st.w[6]), h = WIDE_LD(st.w[7]);
        QSB_UNROLL
        for (int i = 0; i < 64; i++) { V k = WIDE_LD(cols + (size_t)i * stride + x0); WIDE_ROUND(k); }
        WIDE_ST(st.w[0], WIDE_LD(st.w[0]) + a); WIDE_ST(st.w[1], WIDE_LD(st.w[1]) + b); WIDE_ST(st.w[2], WIDE_LD(st.w[2]) + c); WIDE_ST(st.w[3], WIDE_LD(st.w[3]) + d);
        WIDE_ST(st.w[4], WIDE_LD(st.w[4]) + e); WIDE_ST(st.w[5], WIDE_LD(st.w[5]) + f); WIDE_ST(st.w[6], WIDE_LD(st.w[6]) + g); WIDE_ST(st.w[7], WIDE_LD(st.w[7]) + h);
    }
    /* One compression of the blocks w (16 words a lane, changed here) into s, from round `skip` with the working
     * variables v after the rounds before it: sha256_compress_from; with skip 0 and v = s, sha256_compress. */
    QSB_INL void block(V s[8], const V v[8], int skip, V w[16]) {
        V a = v[0], b = v[1], c = v[2], d = v[3], e = v[4], f = v[5], g = v[6], h = v[7];
        QSB_UNROLL
        for (int i = 0; i < 16; i++)
            if (i >= skip) WIDE_ROUND(w[i] + K256[i]);
        QSB_UNROLL
        for (int i = 16; i < 64; i++) {
            WIDE_SCHEDULE(w, i);
            WIDE_ROUND(w[i & 15] + K256[i]);
        }
        s[0] += a; s[1] += b; s[2] += c; s[3] += d; s[4] += e; s[5] += f; s[6] += g; s[7] += h;
    }
    QSB_INL void finish_v(const V in[8], St &out) {
        V w[16], s[8];
        for (int i = 0; i < 8; i++) { w[i] = in[i]; dup(s[i], WIDE_IV[i]); }
        dup(w[8], 0x80000000);
        for (int i = 9; i < 15; i++) dup(w[i], 0);
        dup(w[15], 256);
        block(s, s, 0, w);
        for (int i = 0; i < 8; i++) WIDE_ST(out.w[i], s[i]);
    }
    QSB_INL void finish(const St &in, St &out) {
        V s[8];
        for (int i = 0; i < 8; i++) s[i] = WIDE_LD(in.w[i]);
        finish_v(s, out);
    }
    QSB_INL void digest(const DevJob *j, int g, int d, const uint32_t *kw2, uint32_t lock0, St &out) {
        int nb = (int)j->g_blocks[g][d], at = (int)j->g_lock[g][d];
        alignas(64) uint32_t lk[L];
        for (int l = 0; l < L; l++) lk[l] = lock0 + (uint32_t)l;
        V lock = WIDE_LD(lk);
        V x = ((lock & 0xff) << 24) | ((lock & 0xff00) << 8) | ((lock >> 8) & 0xff00) | (lock >> 24);
        int wi = at >> 2, sh = 8 * (at & 3);
        V w[16], s[8], v[8];
        QSB_UNROLL
        for (int i = 0; i < 16; i++) {
            V t;
            dup(t, j->g_w[g][d][i]);
            if (i == wi) t |= x >> sh;
            if (sh && i == wi + 1) t |= x << (32 - sh);
            w[i] = t;
        }
        for (int i = 0; i < 8; i++) { dup(s[i], j->g_mid[g][d][i]); dup(v[i], j->g_pre[g][d][i]); }
        block(s, v, (int)j->g_skip[g][d], w);
        if (kw2) kw_v(s, kw2);
        else if (nb == 2) {
            QSB_UNROLL
            for (int i = 0; i < 16; i++) {
                V t;
                dup(t, j->g_w[g][d][16 + i]);
                if (sh && i + 16 == wi + 1) t |= x << (32 - sh);
                w[i] = t;
            }
            block(s, s, 0, w);
        }
        finish_v(s, out);
    }
};

/* ============================================================ modes 4 and 7 */

/* A try that the test from the top words let through: the test on the whole digests a and b, then the kernel of
 * search.cu on that one try, which decides, and reports a hit. */
QSB_NOINL static void wide_nonce_decide(const DevJob *j, const WideFilter *f, const uint32_t a8[8], const uint32_t b8[8],
                                        uint64_t index, uint32_t *hit_cnt, uint64_t *hits) {
    uint64_t a[4], b[4];
    wide_limbs(a, a8); wide_limbs(b, b8);
    wide_reduce(a, a); wide_reduce(b, b);
    if (!wide_filter_has(f, wide_double_diff_top(a, b))) return;
    blockIdx.x = 0; threadIdx.x = 0; blockDim.x = 1;
    if (j->mode == MODE_NONCE4) kernel_nonce4(j, index, 1, hit_cnt, hits);
    else kernel_pool(j, index, 1, hit_cnt, hits);
}

/* Whether the wide search takes a job of mode 4 or 7. Mode 4: one scalar for the pool and the scalar (n + 1) / 2, as
 * qsb2/solver.py writes its jobs; the others go to the kernel as they are. */
static int wide_nonce_takes(const DevJob *j) {
    return j->mode == MODE_NONCE4 || (j->mode == MODE_POOL && j->p_shared && j->p_half);
}

/* What the wide search of a job of mode 4 or 7 needs besides the job: made when the job is loaded. Mode 7 looks up
 * x = 2 (z1 - z0), mode 4 at its first position 2 (Y - X): 2 (A - B) of the digests A and B named here. */
typedef struct {
    WideFilter filter;                           /* from the keys of the lookup and its widest window */
    int g[2], d[2];                              /* A and B: gate and digest, as gate_digest takes them */
    const uint32_t *kw2[2];                      /* K + W of the second block of A and of B, where no try changes it */
    alignas(64) uint32_t kw2_tab[2][64];
} WideNonce;

static void wide_nonce_build(WideNonce *t, const DevJob *j) {
    wide_filter_build(&t->filter, j->p_targ, (int)j->p_ntarg, j->g_bound[0]);
    t->g[0] = 0; t->d[0] = 0; t->g[1] = 0; t->d[1] = 1;      /* mode 7: z1 is digest 0, z0 digest 1 */
    if (j->mode == MODE_POOL) {
        if (j->p_chain) {
            t->g[0] = (int)j->c_y[0] / GATE_DIG; t->d[0] = (int)j->c_y[0] % GATE_DIG;
            t->g[1] = (int)j->c_x[0] / GATE_DIG; t->d[1] = (int)j->c_x[0] % GATE_DIG;
        } else { t->d[0] = 1; t->d[1] = 0; }
    }
    for (int k = 0; k < 2; k++) {
        const int g = t->g[k], d = t->d[k];
        t->kw2[k] = NULL;
        if (j->g_blocks[g][d] == 2 && j->g_lock[g][d] + 4 <= 64) {      /* the four bytes end in the first block */
            block_kw(j->g_w[g][d] + 16, t->kw2_tab[k]);
            t->kw2[k] = t->kw2_tab[k];
        }
    }
}

/* A worker of a launch: pieces of its tries, taken from the feed until none is left; try k is index base + k. */
template <class E> QSB_INL void wide_nonce_worker(const DevJob *j, const WideNonce *t, uint64_t base, qsb_feed *feed,
                                                  uint32_t *hit_cnt, uint64_t *hits) {
    enum { L = E::LANES };
    const WideFilter *f = &t->filter;
    uint64_t from, to;
    while (qsb_feed_take(feed, &from, &to))
    for (uint64_t i = base + from, i1 = base + to; i < i1; i += L) {
        uint32_t lock0 = j->g_start + (uint32_t)i;
        typename E::St za, zb;
        E::digest(j, t->g[0], t->d[0], t->kw2[0], lock0, za);
        E::digest(j, t->g[1], t->d[1], t->kw2[1], lock0, zb);
        int cnt = i1 - i < (uint64_t)L ? (int)(i1 - i) : (int)L;
        for (int l = 0; l < cnt; l++) {
            if (!wide_near(f, za.top(l), zb.top(l))) continue;
            uint32_t a8[8], b8[8];
            za.get(l, a8); zb.get(l, b8);
            wide_nonce_decide(j, f, a8, b8, i + (uint64_t)l, hit_cnt, hits);
        }
    }
}

/* ============================================================ mode 8 */

#define WIDE_BUCKET_BYTES 1024

/* What the wide search of a mode-8 job needs besides the job: made when the job is loaded. */
typedef struct {
    WideFilter filter;
    uint32_t nq;                                 /* q / 64: the blocks before the shared end */
    uint32_t dml[SUB_ENT_MAX];                   /* the message offset of the last deletion at entry x */
    uint32_t blk[SUB_ENT_MAX];                   /* its block; nq if the deletion is at q */
    size_t stride;
    uint32_t *rows;                              /* rows[64 x + i]: K + W of round i of the block with the last deletion at x */
    uint32_t *cols;                              /* the same as cols[stride i + x] */
    void *buckets;                               /* for each worker, SUB_FULL_MAX + 2 buckets of WIDE_BUCKET_BYTES */
} WideSub;

template <class E> struct WideBucket {
    typename E::St st;                           /* the states of the waiting tries at the bucket's block */
    uint64_t rank[E::LANES];
    uint32_t n;
};

/* The 16 words of the block at message offset m, with the deletions at the message offsets dm[0 .. nd), ascending:
 * as kernel_subset_runs gathers them. */
static void wide_sub_words(const SubJob *j, const int *dm, int nd, uint32_t m, uint32_t w[16]) {
    for (int wi = 0; wi < 16; wi++) {
        int at = (int)m + 4 * wi, n = 0, split = 0;
        for (int k = 0; k < nd; k++) {
            n += dm[k] <= at;
            split |= dm[k] > at && dm[k] < at + 4;
        }
        if (!split) {
            uint32_t bo = (uint32_t)(at - (int)j->cofs + n * SUB_PUSH);
            w[wi] = j->bw[bo & 3][bo >> 2];
        } else {
            uint32_t v = 0;
            for (int b = 0; b < 4; b++) {
                int nb = 0;
                for (int k = 0; k < nd; k++) nb += dm[k] <= at + b;
                v = (v << 8) | j->base[at + b - (int)j->cofs + nb * SUB_PUSH];
            }
            w[wi] = v;
        }
    }
}

static int wide_sub_takes(const SubJob *j) {
    return j->n_keys && j->n_var == 1 && j->picks >= 2 && j->picks <= SUB_PICKS_MAX;
}

static void wide_sub_build(WideSub *t, const SubJob *j) {
    const int P = (int)j->picks, n = (int)j->n_ent;
    wide_filter_build(&t->filter, j->keys, (int)j->n_keys, j->bound);
    t->nq = j->q / 64;
    t->stride = SUB_ENT_MAX + 16;
    if (!t->rows) {
        t->rows = (uint32_t *)calloc((size_t)(SUB_ENT_MAX + 16) * 64, 4);
        t->cols = (uint32_t *)calloc(t->stride * 64, 4);
        t->buckets = aligned_alloc(64, (size_t)qsb_host_threads * (SUB_FULL_MAX + 2) * WIDE_BUCKET_BYTES);
        if (!t->rows || !t->cols || !t->buckets) die("out of memory");
        memset(t->buckets, 0, (size_t)qsb_host_threads * (SUB_FULL_MAX + 2) * WIDE_BUCKET_BYTES);
    }
    int dm[SUB_PICKS_MAX];
    for (int k = 0; k < P - 1; k++) dm[k] = -1;              /* t - 1 deletions in front of the block */
    for (int x = 0; x < n; x++) {
        uint32_t w[16], kw[64];
        t->dml[x] = j->cofs + j->pos[x] - (uint32_t)(P - 1) * SUB_PUSH;
        t->blk[x] = t->dml[x] / 64;
        if (x < P - 1 || t->dml[x] >= j->q) {               /* never a last deletion, or one at q: no block of its own */
            if (x >= P - 1) t->blk[x] = t->nq;
            continue;
        }
        dm[P - 1] = (int)t->dml[x];
        wide_sub_words(j, dm, P, 64 * t->blk[x], w);
        block_kw(w, kw);
        for (int i = 0; i < 64; i++) t->rows[64 * (size_t)x + i] = t->cols[t->stride * i + x] = kw[i];
    }
}

/* A try that the test from the top words let through: the test on the whole digest, then the kernel of search.cu on
 * that one rank, which decides, and reports a hit. */
QSB_NOINL static void wide_sub_decide(const SubJob *j, const WideFilter *f, const uint32_t z8[8], uint64_t rank,
                                      uint32_t *hit_cnt, uint64_t *hits) {
    uint64_t z[4];
    wide_limbs(z, z8);
    wide_reduce(z, z);
    if (!wide_filter_has(f, wide_double_diff_top(z, j->z0))) return;
    blockIdx.x = 0; threadIdx.x = 0; blockDim.x = 1;
    switch (j->picks) {
    case 3: kernel_subset<3>(j, rank, 1, hit_cnt, hits); break;
    case 4: kernel_subset<4>(j, rank, 1, hit_cnt, hits); break;
    case 5: kernel_subset<5>(j, rank, 1, hit_cnt, hits); break;
    default: die("subset: no kernel for this number of deletions");
    }
}

/* The tries of a bucket from its block b to the end of the preimage, and the test in front of the lookup. */
template <class E> QSB_INL void wide_sub_run(const SubJob *j, const WideSub *t, WideBucket<E> *bk, uint32_t b,
                                             uint32_t *hit_cnt, uint64_t *hits) {
    typename E::St s = bk->st, zs;
    E::kw(s, j->full_kw + b, t->nq - b);
    E::kw(s, j->post_kw, j->v_blk);
    E::finish(s, zs);
    const uint32_t z0_top = (uint32_t)(j->z0[3] >> 32);
    for (uint32_t l = 0; l < bk->n; l++) {
        if (!wide_near(&t->filter, zs.top((int)l), z0_top)) continue;
        uint32_t z8[8];
        zs.get((int)l, z8);
        wide_sub_decide(j, &t->filter, z8, bk->rank[l], hit_cnt, hits);
    }
    bk->n = 0;
}

template <class E> QSB_INL void wide_sub_push(const SubJob *j, const WideSub *t, WideBucket<E> *bks, uint32_t b,
                                              const uint32_t st[8], uint64_t rank, uint32_t *hit_cnt, uint64_t *hits) {
    WideBucket<E> *bk = bks + b;
    bk->st.set((int)bk->n, st);
    bk->rank[bk->n] = rank;
    if (++bk->n == (uint32_t)E::LANES) wide_sub_run<E>(j, t, bk, b, hit_cnt, hits);
}

/* Worker `who` of a launch: pieces of its ranks, taken from the feed until none is left; try k is rank base + k. The
 * buckets keep their tries from one piece to the next, and are emptied at the end. */
template <class E> QSB_INL void wide_sub_worker(const SubJob *j, const WideSub *t, unsigned who, uint64_t base, qsb_feed *feed,
                                                uint32_t *hit_cnt, uint64_t *hits) {
    enum { L = E::LANES };
    static_assert(sizeof(WideBucket<E>) <= WIDE_BUCKET_BYTES, "a bucket is larger than its slot");
    const int P = (int)j->picks, n = (int)j->n_ent;
    const uint32_t nq = t->nq;
    WideBucket<E> *bks = (WideBucket<E> *)((char *)t->buckets + (size_t)who * (SUB_FULL_MAX + 2) * WIDE_BUCKET_BYTES);
    int c[SUB_PICKS_MAX], dm[SUB_PICKS_MAX];
    for (uint32_t b = 0; b <= nq; b++) bks[b].n = 0;
    uint64_t from, to;
    while (qsb_feed_take(feed, &from, &to)) {
    const uint64_t r0 = base + from;
    {                                            /* the subset of rank r0, as subset_unrank */
        uint64_t r = r0;
        int x = 0;
        for (int i = 0; i < P; i++) {
            int left = P - 1 - i;
            while (1) {
                uint64_t b = j->binom[n - 1 - x][left];
                if (r < b) break;
                r -= b;
                x++;
            }
            c[i] = x++;
        }
    }
    /* S[k]: the hash state at the block boundary sb[k], at or before deletion k, of the message with deletions
     * 0 .. k - 1. S[P - 1] is where the tries of the first P - 1 deletions start. */
    uint32_t S[SUB_PICKS_MAX][8], sb[SUB_PICKS_MAX], w[16];
    uint64_t r = r0, left = to - from;
    int x = c[P - 1], lvl = 0;
    while (left) {
        if (lvl == 0) {
            for (int i = 0; i < 8; i++) S[0][i] = j->mid[c[0]][i];
            sb[0] = j->mid_at[c[0]];
        }
        for (int k = lvl; k < P - 1; k++) {
            dm[k] = (int)(j->cofs + j->pos[c[k]]) - k * SUB_PUSH;
            while (sb[k] + 64 <= (uint32_t)dm[k]) {
                wide_sub_words(j, dm, k, sb[k], w);
                wide_compress1(S[k], w);
                sb[k] += 64;
            }
            for (int i = 0; i < 8; i++) S[k + 1][i] = S[k][i];
            sb[k + 1] = sb[k];
        }
        uint32_t T[8], tm = sb[P - 1];           /* the message with the first P - 1 deletions, hashed up to tm */
        for (int i = 0; i < 8; i++) T[i] = S[P - 1][i];
        while (x < n && left) {
            const uint32_t bx = t->blk[x];
            if (bx == nq || (uint32_t)dm[P - 2] > 64 * bx) {
                /* the last deletion at q, where the shared end starts; or an earlier deletion in the same block,
                 * whose words are gathered for this subset alone */
                while (tm < 64 * bx) { wide_sub_words(j, dm, P - 1, tm, w); wide_compress1(T, w); tm += 64; }
                uint32_t st[8];
                for (int i = 0; i < 8; i++) st[i] = T[i];
                if (bx < nq) {
                    dm[P - 1] = (int)t->dml[x];
                    wide_sub_words(j, dm, P, tm, w);
                    wide_compress1(st, w);
                    wide_sub_push<E>(j, t, bks, bx + 1, st, r, hit_cnt, hits);
                } else wide_sub_push<E>(j, t, bks, nq, st, r, hit_cnt, hits);
                x++; r++; left--;
                continue;
            }
            /* neighbouring last deletions, each in a block that depends on x alone: one vector */
            typename E::St lanes;
            const int x0 = x;
            int k = 0;
            while (k < (int)L && x < n && left && t->blk[x] < nq) {
                while (tm < 64 * t->blk[x]) { wide_sub_words(j, dm, P - 1, tm, w); wide_compress1(T, w); tm += 64; }
                lanes.set(k, T);
                k++; x++; left--;
            }
            for (int l = k; l < (int)L; l++) lanes.set(l, T);
            E::kw_each(lanes, t->rows, t->cols, t->stride, (uint32_t)x0);
            for (int l = 0; l < k; l++) {
                uint32_t st[8];
                lanes.get(l, st);
                wide_sub_push<E>(j, t, bks, t->blk[x0 + l] + 1, st, r + (uint64_t)l, hit_cnt, hits);
            }
            r += (uint64_t)k;
        }
        if (!left) break;
        /* the next first P - 1 deletions in lexicographic order */
        int i = P - 2;
        while (i >= 0 && c[i] == n - P + i) i--;
        if (i < 0) break;
        c[i]++;
        for (int k = i + 1; k < P - 1; k++) c[k] = c[k - 1] + 1;
        x = c[P - 2] + 1;
        lvl = i;
    }
    }
    /* the tries still waiting: a bucket moves one block on and joins the next, which runs whenever it is full */
    for (uint32_t b = 0; b <= nq; b++) {
        WideBucket<E> *bk = bks + b;
        if (!bk->n) continue;
        if (b == nq) { wide_sub_run<E>(j, t, bk, b, hit_cnt, hits); break; }
        typename E::St s = bk->st;
        uint64_t rank[L];
        const uint32_t cnt = bk->n;
        for (uint32_t l = 0; l < cnt; l++) rank[l] = bk->rank[l];
        bk->n = 0;
        E::kw(s, j->full_kw + b, 1);
        for (uint32_t l = 0; l < cnt; l++) {
            uint32_t st[8];
            s.get((int)l, st);
            wide_sub_push<E>(j, t, bks, b + 1, st, rank[l], hit_cnt, hits);
        }
    }
}

/* ============================================================ the widths, and a launch */

static void wide_nonce_1(const DevJob *j, const WideNonce *f, uint64_t a, qsb_feed *b, uint32_t *hc, uint64_t *h) { wide_nonce_worker<WideOne>(j, f, a, b, hc, h); }
static void wide_nonce_4(const DevJob *j, const WideNonce *f, uint64_t a, qsb_feed *b, uint32_t *hc, uint64_t *h) { wide_nonce_worker<WideVec<4> >(j, f, a, b, hc, h); }
static void wide_sub_1(const SubJob *j, const WideSub *t, unsigned w, uint64_t r, qsb_feed *n, uint32_t *hc, uint64_t *h) { wide_sub_worker<WideOne>(j, t, w, r, n, hc, h); }
static void wide_sub_4(const SubJob *j, const WideSub *t, unsigned w, uint64_t r, qsb_feed *n, uint32_t *hc, uint64_t *h) { wide_sub_worker<WideVec<4> >(j, t, w, r, n, hc, h); }

#if defined(__x86_64__)
/* 8 and 16 lanes: the same code compiled for AVX2 and for AVX-512, and run only where the CPU has them. */
#define WIDE_T256 __attribute__((target("avx2")))
#define WIDE_T512 __attribute__((target("avx512f,avx512bw,avx512vl,avx512dq")))
WIDE_T256 static void wide_nonce_8(const DevJob *j, const WideNonce *f, uint64_t a, qsb_feed *b, uint32_t *hc, uint64_t *h) { wide_nonce_worker<WideVec<8> >(j, f, a, b, hc, h); }
WIDE_T512 static void wide_nonce_16(const DevJob *j, const WideNonce *f, uint64_t a, qsb_feed *b, uint32_t *hc, uint64_t *h) { wide_nonce_worker<WideVec<16> >(j, f, a, b, hc, h); }
WIDE_T256 static void wide_sub_8(const SubJob *j, const WideSub *t, unsigned w, uint64_t r, qsb_feed *n, uint32_t *hc, uint64_t *h) { wide_sub_worker<WideVec<8> >(j, t, w, r, n, hc, h); }
WIDE_T512 static void wide_sub_16(const SubJob *j, const WideSub *t, unsigned w, uint64_t r, qsb_feed *n, uint32_t *hc, uint64_t *h) { wide_sub_worker<WideVec<16> >(j, t, w, r, n, hc, h); }
static int wide_has_8(void) { return __builtin_cpu_supports("avx2"); }
static int wide_has_16(void) {
    return __builtin_cpu_supports("avx512f") && __builtin_cpu_supports("avx512bw") && __builtin_cpu_supports("avx512vl")
           && __builtin_cpu_supports("avx512dq");
}
#else
#define wide_nonce_8 wide_nonce_4
#define wide_nonce_16 wide_nonce_4
#define wide_sub_8 wide_sub_4
#define wide_sub_16 wide_sub_4
static int wide_has_8(void) { return 0; }
static int wide_has_16(void) { return 0; }
#endif

static int wide_lanes = -1;                      /* --lanes: at most this many; -1: this build's choice */

/* The width to run: 0 and 1 as asked; else the widest of 16, 8 and 4 that this CPU has and --lanes allows. Without
 * --lanes: 16 where the CPU has AVX-512; else, in a build with the SHA-256 instructions, one try at a time through
 * them; else 8 with AVX2, else 4. */
static void wide_setup(void) {
    int most = wide_lanes;
    if (most < 0) {
#if defined(QSB_X86_SHA) || defined(QSB_ARM_SHA)
        most = wide_has_16() ? 16 : 1;
#else
        most = 16;
#endif
    }
    if (most >= 16 && wide_has_16()) wide_lanes = 16;
    else if (most >= 8 && wide_has_8()) wide_lanes = 8;
    else if (most >= 4) wide_lanes = 4;
    else wide_lanes = most > 0;
}

/* Tries of a piece: a few tenths of a millisecond of work, so that the workers end a launch together. */
#define WIDE_NONCE_PIECE 2048
#define WIDE_SUB_PIECE 1024

static void wide_nonce_launch(const DevJob *j, const WideNonce *f, uint64_t base, uint32_t count, uint32_t *hit_cnt, uint64_t *hits) {
    qsb_host_parallel(count, WIDE_NONCE_PIECE, [=](unsigned, qsb_feed *feed) {
        switch (wide_lanes) {
        case 16: wide_nonce_16(j, f, base, feed, hit_cnt, hits); break;
        case 8: wide_nonce_8(j, f, base, feed, hit_cnt, hits); break;
        case 4: wide_nonce_4(j, f, base, feed, hit_cnt, hits); break;
        default: wide_nonce_1(j, f, base, feed, hit_cnt, hits);
        }
    });
}

static void wide_sub_launch(const SubJob *j, const WideSub *t, uint64_t base, uint32_t count, uint32_t *hit_cnt, uint64_t *hits) {
    qsb_host_parallel(count, WIDE_SUB_PIECE, [=](unsigned w, qsb_feed *feed) {
        switch (wide_lanes) {
        case 16: wide_sub_16(j, t, w, base, feed, hit_cnt, hits); break;
        case 8: wide_sub_8(j, t, w, base, feed, hit_cnt, hits); break;
        case 4: wide_sub_4(j, t, w, base, feed, hit_cnt, hits); break;
        default: wide_sub_1(j, t, w, base, feed, hit_cnt, hits);
        }
    });
}

#endif
