/* shared.h: what the CUDA source (search.cu) and the Metal kernels (search.metal) share: the sizes and layouts of the
 * jobs (DevJob for modes 4, 5 and 7; SubJob for modes 6 and 8), the SHA-256 round constants, and one round and one
 * schedule step of SHA-256 as macros. The integer types are macros, since Metal names them uint, ulong and uchar.
 * The includer defines ROR32(x, n), a rotation to the right, before a round is used. */
#ifndef QSB_SHARED_H
#define QSB_SHARED_H

#ifndef QSB_U32
#define QSB_U32 uint32_t
#define QSB_U64 uint64_t
#define QSB_U8 uint8_t
#endif

#define SUB_ENTRIES 150                      /* mode 6: dummy signatures of a subset component */
#define SUB_PICKS 7                          /* mode 6: of which a spend deletes this many */
#define SUB_ENT_MAX 240                      /* mode 8: list entries a component may choose among */
#define SUB_PICKS_MAX 7                      /* deletions of a try, at most */
#define SUB_KEYS_MAX 128                     /* mode 8: signed scalars of a component's vector */
#define SUB_PUSH 10                          /* bytes of a dummy signature's push: 0x09 and nine bytes */
#define SUB_BASE_MAX 10240                   /* bytes of the script code after the component's first separator */
#define SUB_RUN 8                            /* mode 6: consecutive ranks a thread tries (--run) */
#define SUB_VAR_MAX 8                        /* mode 6: nonces a job may carry, each with its own end of the preimage */
#define SUB_VAR_BLOCKS 4                     /* blocks of post, at most, in which those nonces differ */
#define SUB_FULL_MAX (SUB_BASE_MAX / 64 + 8)  /* message blocks before q */
#define SUB_POST_MAX 4096                    /* 32-bit words of the preimage's end, which every subset shares */
#define POOL_MAX 160                         /* openings of a pool, both banks included */
#define POOL_WORDS 5                         /* 32-bit words of a set of openings */
#define GATE_MAX 10                          /* positions of a job */
#define GATE_DIG 8                           /* digests in one row of the job's tables */
#define MAX_HITS 256

typedef struct {
    QSB_U32 mode;
    QSB_U32 g_count, g_start;
    QSB_U64 g_floor[GATE_MAX][4];               /* exact lengths: a bound passes only above its floor */
    /* the openings' second numbers and inverse scalars; with one scalar the sorted signed second numbers */
    QSB_U32 p_n, p_shared, p_ntarg, p_banked, p_C, p_B;   /* two banks: C common openings, then B of bank 0, then B of bank 1 */
    QSB_U32 p_chain, p_half, p_ndig;            /* shared digests: p_ndig of them, position g takes c_x[g] and c_y[g]; half: k^-1 = 2 */
    QSB_U32 c_x[GATE_MAX], c_y[GATE_MAX];
    QSB_U64 p_kinv[POOL_MAX][4], p_s0[POOL_MAX][4];
    QSB_U64 p_targ[2 * POOL_MAX][4];
    QSB_U32 p_tid[2 * POOL_MAX];
    QSB_U32 g_blocks[GATE_MAX][GATE_DIG], g_lock[GATE_MAX][GATE_DIG], g_skip[GATE_MAX][GATE_DIG];
    QSB_U32 g_mid[GATE_MAX][GATE_DIG][8];       /* the hash state in front of the block that holds the locktime */
    QSB_U32 g_pre[GATE_MAX][GATE_DIG][8];       /* the working variables after the g_skip rounds of that block that no locktime reaches */
    QSB_U32 g_w[GATE_MAX][GATE_DIG][32];        /* that block and the one after it, as big-endian words, with the locktime bytes 0 */
    QSB_U64 g_bound[GATE_MAX][4];
} DevJob;

typedef struct {
    QSB_U64 z0[4];                              /* the component's second digest, below n */
    QSB_U64 bound[4], floor_[4];                /* T has exactly D bytes: floor < u <= bound */
    QSB_U64 s0[4], ns0[4];                      /* mode 6: the public second number and n minus it */
    QSB_U32 n_keys;                             /* mode 8: the signed scalars, sorted, and their ids; 0 in mode 6 */
    QSB_U64 keys[SUB_KEYS_MAX][4];
    QSB_U32 kid[SUB_KEYS_MAX];
    QSB_U32 n_ent, picks;                       /* the pushes a try chooses among, and how many it deletes */
    QSB_U32 base_len, cofs, q, n_post;          /* cofs: message offset of base[0]; q: where `post` starts */
    QSB_U32 pos[SUB_ENT_MAX];                   /* offsets in base of the dummy-signature pushes, ascending */
    QSB_U32 mid[SUB_ENT_MAX][8];                /* the hash state at the block boundary before pos[k] */
    QSB_U32 mid_at[SUB_ENT_MAX];                /* the message offset of that boundary */
    QSB_U64 binom[SUB_ENT_MAX + 1][SUB_PICKS_MAX + 1];
    QSB_U8 base[SUB_BASE_MAX];
    QSB_U32 post[SUB_POST_MAX];
    alignas(16) QSB_U32 post_kw[SUB_POST_MAX / 16][64];     /* K[i] + W[i] of each block of post */
    /* Several nonces: the sequence number and the locktime lie in the last blocks of the preimage, so a job may carry
     * n_var nonces of one transaction. Their preimages are the same up to block v_blk of post; each has its own z0
     * and its own v_nblk last blocks. With one nonce, v_blk is the whole of post and v_nblk is 0. */
    QSB_U32 n_var, v_blk, v_nblk;
    QSB_U64 z0v[SUB_VAR_MAX][4];
    QSB_U32 var_post[SUB_VAR_MAX][SUB_VAR_BLOCKS * 16];
    alignas(16) QSB_U32 var_kw[SUB_VAR_MAX][SUB_VAR_BLOCKS][64];
    QSB_U32 bw[4][SUB_BASE_MAX / 4 + 1];        /* bw[o][i]: the four bytes of base from 4 i + o, big-endian */
    /* K + W of message block B as it is once all 7 deletions lie before it: from there on the bytes are the same for
     * every subset, at the same message offsets, so a block after a try's last deletion needs no gathering and no
     * schedule. For the blocks before q (post covers the rest). */
    alignas(16) QSB_U32 full_kw[SUB_FULL_MAX][64];
} SubJob;

#define K256_VALUES                                                                                \
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, \
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, \
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, \
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, \
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, \
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, \
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, \
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2

/* One round, with kw = K[i] + W[i]. Uses and updates the working variables a .. h. */
#define SHA_ROUND(kw) do {                                                                       \
        uint32_t t1_ = h + ROR32(e ^ ROR32(e, 5) ^ ROR32(e, 19), 6) + ((e & f) ^ (~e & g)) + (kw);  \
        uint32_t t2_ = ROR32(a ^ ROR32(a, 11) ^ ROR32(a, 20), 2) + ((a & b) ^ (a & c) ^ (b & c));  \
        h = g; g = f; f = e; e = d + t1_; d = c; c = b; b = a; a = t1_ + t2_;                      \
    } while (0)

/* The schedule word of round i >= 16, kept in a ring of 16. */
#define SHA_SCHEDULE(w, i) do {                                                                  \
        uint32_t w15_ = w[((i) + 1) & 15], w2_ = w[((i) + 14) & 15];                              \
        w[(i) & 15] += (ROR32(w15_, 7) ^ ROR32(w15_, 18) ^ (w15_ >> 3)) + w[((i) + 9) & 15]        \
                     + (ROR32(w2_, 17) ^ ROR32(w2_, 19) ^ (w2_ >> 10));                           \
    } while (0)

#endif
