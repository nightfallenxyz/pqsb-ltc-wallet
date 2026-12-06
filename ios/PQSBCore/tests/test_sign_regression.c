/* Host regression test for the Dec 6 sign crash (follow-up to dd3115e).
 *
 * Ash's report, corrected: the OLD all-59 locks solved in 1 section
 * (~221 tries). Real level-80 locks previously solved in 1-7 sections
 * and WORKED (the c7a93c1d... send went through). On the latest builds
 * a level-80 solve consistently runs 13-14 sections and then crashes
 * when it tries to sign. That is a regression, not a long-standing
 * wall: the sign path itself must be at fault for the specific HIT
 * these solves find.
 *
 * This test fuzzes the exact sign path the app uses
 * (pqsb_wallet_sign_spend_limits) at scale, under ASan/UBSan:
 *  - several freshly generated REAL level-80 locks (limits {56,59x8}),
 *  - spends with and without a change output,
 *  - locktimes swept from the job start, random locktimes across the
 *    full 2^29 range of sequences 1..16, and locktimes in the
 *    sequence 13-14 band specifically (500000000 + 13*2^29 + k),
 *  - every call must return 0 (signed), -2 (bad HIT: no solution),
 *    -3 (model/serialize failure) or -1 (bad args) -- never crash,
 *    never hang; every signed tx must be well-formed (parseable
 *    version/marker/flag/locktime, witness item count 51).
 *  - NOTE: a random locktime is essentially never a signable
 *    solution at level 80 (~1 per billions of tries), so this fuzz
 *    expects signed == 0. It proves the sign path never crashes and
 *    always returns a clean code at locktimes that do not sign.
 *    Signing at real solutions is covered by test_wallet.c (legacy
 *    vector HITs) and test_hit_sign.c / test_long_solve.c
 *    (solver-driven HITs).
 *
 * Build: g++ -O1 -g -fsanitize=address,undefined -std=gnu++17 -pthread -I.. \
 *        test_sign_regression.c ../pqsb_hash.c ../pqsb_u256.c ../pqsb_lock.c \
 *        ../pqsb_wallet.c ../pqsb_solver.cpp -o test_sign_regression
 * Run:  ./test_sign_regression
 * Broadcasts nothing. Touches no network.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "../pqsb_lock.h"
#include "../pqsb_hash.h"
#include "../pqsb_wallet.h"
#include "../pqsb_solver.h"

static int fails = 0;
static int signed_n = 0, badhit_n = 0, modelfail_n = 0;
#define CHECK(cond, msg) do { if (cond) printf("ok   %s\n", msg); else { printf("FAIL %s\n", msg); fails++; } } while (0)

/* deterministic PRNG for the fuzz (xorshift64) so runs are repeatable */
static uint64_t rng_state = 0x9e3779b97f4a7c15ULL;
static uint64_t rng_next(void) {
    uint64_t x = rng_state; x ^= x << 13; x ^= x >> 7; x ^= x << 17; rng_state = x; return x;
}

static int sign_once(const uint8_t *secret, const uint8_t *funding_txid,
                     const uint8_t *dest, size_t dest_len, int64_t dest_amt,
                     const uint8_t *chg, size_t chg_len, int64_t chg_amt,
                     uint32_t seq, uint32_t locktime, int *out_rc, size_t *out_len) {
    uint8_t raw[8192]; size_t raw_len = 0;
    int rc = pqsb_wallet_sign_spend_limits(secret, PQSB_WALLET_SECRET_LEN,
        funding_txid, 0, 50000, dest, dest_len, dest_amt,
        chg, chg_len, chg_amt, seq, locktime,
        raw, sizeof raw, &raw_len, PQSB_LIMITS80_REAL);
    *out_rc = rc; *out_len = raw_len;
    if (rc == 0) {
        signed_n++;
        /* well-formed segwit tx: version 2, marker 0, flag 1, 1 input,
         * locktime matches, witness item count 51. Parse defensively. */
        if (raw_len < 10) return 0;
        uint32_t ver = raw[0] | (raw[1] << 8) | (raw[2] << 16) | ((uint32_t)raw[3] << 24);
        if (ver != 2) return 0;
        if (raw[4] != 0 || raw[5] != 1) return 0;
        uint32_t lt = raw[raw_len-4] | (raw[raw_len-3] << 8) | (raw[raw_len-2] << 16) | ((uint32_t)raw[raw_len-1] << 24);
        if (lt != locktime) return 0;
        /* witness item count: walk inputs/outputs. Input script empty,
         * outputs: dest (25 bytes) + optional change (34 bytes). */
        size_t at = 6; /* version+marker+flag */
        if (at >= raw_len || raw[at++] != 1) return 0; /* vin count */
        at += 36; /* outpoint */
        if (at >= raw_len || raw[at++] != 0) return 0; /* script len 0 */
        at += 4; /* sequence */
        if (at >= raw_len) return 0;
        int nout = raw[at++];
        for (int i = 0; i < nout; i++) {
            at += 8; if (at >= raw_len) return 0;
            size_t sl = raw[at++]; at += sl; if (at > raw_len) return 0;
        }
        if (at >= raw_len) return 0;
        int nwit = raw[at++];
        if (nwit != 51) return 0;
        return 1;
    } else if (rc == -2) { badhit_n++; return 1; }
    else if (rc == -3) { modelfail_n++; return 1; }
    else if (rc == -1) { return 1; }
    return 0; /* unknown rc: treat as failure */
}

int main(void) {
    /* fixed funding outpoint + scripts, app-shaped */
    uint8_t funding_txid[32];
    for (int i = 0; i < 32; i++) funding_txid[i] = (uint8_t)(0x11 + i);
    /* P2PKH dest script (25 bytes): DUP HASH160 <20> EQUALVERIFY CHECKSIG */
    uint8_t dest[25] = {0x76, 0xa9, 0x14, 0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x00,0x11,0x22,0x33,0x88,0xac};
    /* P2WSH change script (34 bytes) */
    uint8_t chg[34] = {0x00, 0x20};
    for (int i = 0; i < 32; i++) chg[2+i] = (uint8_t)(0x77 + i);

    const int NLOCKS = 3;
    const uint32_t JOB_START = 500000000u;
    const uint64_t JOB_COUNT = 1ULL << 29;
    int total_calls = 0;

    for (int li = 0; li < NLOCKS; li++) {
        pqsb_lock lock;
        if (!pqsb_lock_generate(&lock, PQSB_LIMITS80_REAL, 9, 79, 4)) {
            printf("FAIL lock %d did not generate\n", li); fails++; continue;
        }
        uint8_t secret[PQSB_WALLET_SECRET_LEN];
        for (int j = 0; j < 79; j++) u256_to_bytes_be(&lock.s[j], secret + 32 * j);
        u256_to_bytes_be(&lock.key, secret + 32 * 79);
        char addr[128];
        if (!pqsb_p2wsh_address("main", lock.script, lock.script_len, addr, sizeof addr)) {
            printf("FAIL lock %d has no address\n", li); fails++; continue;
        }
        printf("lock %d: %s\n", li, addr);

        /* 1. sweep from the job start (first 300 locktimes, seq 1) */
        for (uint32_t k = 0; k < 300; k++) {
            int rc; size_t len;
            if (!sign_once(secret, funding_txid, dest, sizeof dest, 48000,
                           NULL, 0, 0, 0x80000001, JOB_START + k, &rc, &len)) {
                printf("FAIL lock %d sweep locktime %u rc=%d\n", li, JOB_START + k, rc); fails++;
            }
            total_calls++;
        }
        /* 2. random locktimes across sequences 1..16 (with change) */
        for (int k = 0; k < 300; k++) {
            uint32_t seq = 1 + (uint32_t)(rng_next() % 16);
            uint64_t off = rng_next() % JOB_COUNT;
            uint32_t lt = JOB_START + (uint32_t)off;
            int rc; size_t len;
            if (!sign_once(secret, funding_txid, dest, sizeof dest, 30000,
                           chg, sizeof chg, 18000, 0x80000000u | seq, lt, &rc, &len)) {
                printf("FAIL lock %d random seq %u locktime %u rc=%d\n", li, seq, lt, rc); fails++;
            }
            total_calls++;
        }
        /* 3. the sequence 13-14 band specifically (with change) */
        for (int k = 0; k < 200; k++) {
            uint32_t seq = 13 + (uint32_t)(rng_next() % 2);
            uint64_t off = (uint64_t)(seq - 1) * JOB_COUNT + (rng_next() % JOB_COUNT);
            /* locktime is start + offset INSIDE the sequence, not the
             * absolute offset: the solver reports b = start + offset
             * within the sequence's 2^29 range. */
            uint32_t lt = JOB_START + (uint32_t)(rng_next() % JOB_COUNT);
            int rc; size_t len;
            if (!sign_once(secret, funding_txid, dest, sizeof dest, 30000,
                           chg, sizeof chg, 18000, 0x80000000u | seq, lt, &rc, &len)) {
                printf("FAIL lock %d seq13/14 seq %u locktime %u rc=%d\n", li, seq, lt, rc); fails++;
            }
            (void)off;
            total_calls++;
        }
        /* 4. boundary locktimes: start of range, end of range, seq edges */
        uint32_t edges[] = {JOB_START, JOB_START + 1, JOB_START + (uint32_t)JOB_COUNT - 1,
                            JOB_START + (uint32_t)JOB_COUNT - 2, JOB_START + 0x1000000};
        for (size_t k = 0; k < sizeof edges / sizeof edges[0]; k++) {
            int rc; size_t len;
            if (!sign_once(secret, funding_txid, dest, sizeof dest, 48000,
                           NULL, 0, 0, 0x8000000d, edges[k], &rc, &len)) {
                printf("FAIL lock %d edge locktime %u rc=%d\n", li, edges[k], rc); fails++;
            }
            total_calls++;
        }
        pqsb_lock_wipe(&lock);
    }
    printf("sign calls: %d (signed=%d badHit(-2)=%d modelFail(-3)=%d)\n",
           total_calls, signed_n, badhit_n, modelfail_n);
    /* A random locktime is essentially never a signable solution at
     * level 80 (about one per billions of tries), so signed_n == 0
     * is the EXPECTED outcome here, not a failure: this fuzz proves
     * the sign path never crashes and always returns a clean code
     * at locktimes that do not sign. Signing at real solutions is
     * covered by test_wallet.c (legacy vector HITs) and
     * test_hit_sign.c / test_long_solve.c (solver-driven HITs). */
    CHECK(badhit_n > 0, "bad HITs (-2) seen and handled, not crashed");
    CHECK(modelfail_n == 0, "no model/serialize failures (-3) at fuzzed locktimes");
    if (fails == 0) printf("RESULT: ALL PASS\n");
    else printf("RESULT: %d FAILURES\n", fails);
    return fails ? 1 : 0;
}
