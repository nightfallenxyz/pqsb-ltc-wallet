/* sha256_armv8.h: the SHA-256 compression of search.cu with the SHA-256 instructions of ARMv8 (FEAT_SHA256),
 * for the CPU build on Apple silicon and other 64-bit ARM cores. Used only when QSB_ARM_SHA is defined:
 *
 *     g++ -O2 -std=gnu++17 -x c++ -DQSB_HOST_BUILD -DQSB_ARM_SHA -pthread -o search_armsha_cpu search.cu
 *
 * Without QSB_ARM_SHA, search.cu keeps its own C code and this file is not read, so the x86 build and the CUDA
 * build are what they were.
 *
 * Both functions compute exactly what the C versions do:
 *   sha256_compress(s, m)                 one compression of the block m (16 big-endian words) into the state s;
 *   sha256_compress_from(out, s, v, skip, m)
 *                                         the C version starts at round `skip` from the working variables v, which the
 *                                         host computed once from s and the first `skip` words of the block. Those words
 *                                         are the same in m, so a whole compression from s gives the same result. The
 *                                         rounds before a multiple of four are done here from v in C, and the rest with
 *                                         the instructions, four rounds at a time;
 *   sha256_compress_kw(s, kw)             a compression from the block's whole schedule with the round constants
 *                                         added, kw[i] = K[i] + W[i] (mode 8's shared blocks): the instructions take
 *                                         K + W as it is.
 */
#ifndef QSB_SHA256_ARMV8_H
#define QSB_SHA256_ARMV8_H

#include <arm_neon.h>

#if !defined(__ARM_FEATURE_SHA2) && !defined(__ARM_FEATURE_CRYPTO)
#error "QSB_ARM_SHA needs the SHA-256 instructions: compile for armv8-a+sha2 (on by default for Apple arm64)"
#endif

/* The schedule's next four words, from the four before them: W[i..i+3] from W[i-16..i-1]. */
#define QSB_SHA_SCHED(m0, m1, m2, m3) vsha256su1q_u32(vsha256su0q_u32((m0), (m1)), (m2), (m3))

/* Rounds 4q to 4q + 3 on (abcd, efgh) with the words in `msg`. */
#define QSB_SHA_QUAD(abcd, efgh, msg, q) do {                               \
        uint32x4_t wk_ = vaddq_u32((msg), vld1q_u32(K256 + 4 * (q)));       \
        uint32x4_t abcd_ = (abcd);                                          \
        (abcd) = vsha256hq_u32((abcd), (efgh), wk_);                        \
        (efgh) = vsha256h2q_u32((efgh), abcd_, wk_);                        \
    } while (0)

/* Rounds from quad q0 on, given the working variables and the first four groups of words of the schedule that the
 * rounds from 4 q0 need: m[k] holds W[4 (q0 + k) .. 4 (q0 + k) + 3] for q0 <= 3 when built from the block. */
static inline void qsb_sha_rounds(uint32x4_t *abcd, uint32x4_t *efgh, uint32x4_t m0, uint32x4_t m1, uint32x4_t m2, uint32x4_t m3, int q0) {
    /* m0..m3 are W[0..15] as four groups. The groups are advanced in place: after quad q, group q % 4 becomes the group
     * of quad q + 4. */
    uint32x4_t m[4] = {m0, m1, m2, m3};
    for (int q = 0; q < 16; q++) {
        if (q >= q0) QSB_SHA_QUAD(*abcd, *efgh, m[q & 3], q);
        if (q < 12) m[q & 3] = QSB_SHA_SCHED(m[q & 3], m[(q + 1) & 3], m[(q + 2) & 3], m[(q + 3) & 3]);
    }
}

__device__ void sha256_compress(uint32_t s[8], const uint32_t *m) {
    uint32x4_t abcd = vld1q_u32(s), efgh = vld1q_u32(s + 4);
    uint32x4_t abcd0 = abcd, efgh0 = efgh;
    qsb_sha_rounds(&abcd, &efgh, vld1q_u32(m), vld1q_u32(m + 4), vld1q_u32(m + 8), vld1q_u32(m + 12), 0);
    vst1q_u32(s, vaddq_u32(abcd, abcd0));
    vst1q_u32(s + 4, vaddq_u32(efgh, efgh0));
}

__device__ void sha256_compress_from(uint32_t out[8], const uint32_t s[8], const uint32_t v[8], int skip, const uint32_t *m) {
    /* The rounds from `skip` up to the next multiple of four, in C as search.cu does them. skip is below 16, so
     * these rounds read block words only. */
    uint32_t a = v[0], b = v[1], c = v[2], d = v[3], e = v[4], f = v[5], g = v[6], h = v[7];
    int q0 = (skip + 3) >> 2;
    for (int i = skip; i < 4 * q0; i++) {
        uint32_t t1 = h + (ROR32(e, 6) ^ ROR32(e, 11) ^ ROR32(e, 25)) + ((e & f) ^ (~e & g)) + K256[i] + m[i];
        uint32_t t2 = (ROR32(a, 2) ^ ROR32(a, 13) ^ ROR32(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
        h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    uint32_t w8[8] = {a, b, c, d, e, f, g, h};
    uint32x4_t abcd = vld1q_u32(w8), efgh = vld1q_u32(w8 + 4);
    qsb_sha_rounds(&abcd, &efgh, vld1q_u32(m), vld1q_u32(m + 4), vld1q_u32(m + 8), vld1q_u32(m + 12), q0);
    vst1q_u32(out, vaddq_u32(abcd, vld1q_u32(s)));
    vst1q_u32(out + 4, vaddq_u32(efgh, vld1q_u32(s + 4)));
}

__device__ void sha256_compress_kw(uint32_t s[8], const uint32_t *kw) {
    uint32x4_t abcd = vld1q_u32(s), efgh = vld1q_u32(s + 4);
    uint32x4_t abcd0 = abcd, efgh0 = efgh;
    for (int q = 0; q < 16; q++) {
        uint32x4_t wk = vld1q_u32(kw + 4 * q), abcd_ = abcd;
        abcd = vsha256hq_u32(abcd, efgh, wk);
        efgh = vsha256h2q_u32(efgh, abcd_, wk);
    }
    vst1q_u32(s, vaddq_u32(abcd, abcd0));
    vst1q_u32(s + 4, vaddq_u32(efgh, efgh0));
}

/* sha256_compress_kw for n blocks in a row on four states at once: s[k] takes kw[0], .., kw[n - 1]. One state alone
 * leaves the instructions' units idle most of the time, since a round waits for the round before it; four states
 * take turns. The mirror of sha256_x86.h's function: not run and not timed on an ARM core yet. */
#define QSB_SHA_KW_X4 1
static inline void sha256_compress_kw_x4(uint32_t (*s)[8], const uint32_t (*kw)[64], uint32_t n) {
    uint32x4_t abcd[4], efgh[4], abcd0[4], efgh0[4];
    for (int k = 0; k < 4; k++) { abcd[k] = vld1q_u32(s[k]); efgh[k] = vld1q_u32(s[k] + 4); }
    for (uint32_t b = 0; b < n; b++) {
        for (int k = 0; k < 4; k++) { abcd0[k] = abcd[k]; efgh0[k] = efgh[k]; }
        for (int q = 0; q < 16; q++) {
            uint32x4_t wk = vld1q_u32(kw[b] + 4 * q);
            for (int k = 0; k < 4; k++) {
                uint32x4_t abcd_ = abcd[k];
                abcd[k] = vsha256hq_u32(abcd[k], efgh[k], wk);
                efgh[k] = vsha256h2q_u32(efgh[k], abcd_, wk);
            }
        }
        for (int k = 0; k < 4; k++) { abcd[k] = vaddq_u32(abcd[k], abcd0[k]); efgh[k] = vaddq_u32(efgh[k], efgh0[k]); }
    }
    for (int k = 0; k < 4; k++) { vst1q_u32(s[k], abcd[k]); vst1q_u32(s[k] + 4, efgh[k]); }
}

#endif
