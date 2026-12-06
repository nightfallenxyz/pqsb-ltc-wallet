/* Host regression test for the Dec 6 sign crash, round 2.
 *
 * The random-locktime fuzz (test_sign_regression.c) signed 0 of 2415
 * locktimes: a random locktime almost never passes try_tx, so it
 * only exercised try_tx's early exit. The app only ever signs at
 * SOLVER-REPORTED HITs, so this test drives the app's exact loop:
 * build a job per sequence, run pqsb_solve in 16M-try chunks (the
 * app's chunk size, 4 threads), and sign every HIT the solver
 * reports, for real level-80 locks, sequences 1 and 13 (the band
 * where Ash's solves crash). Every sign must return 0/-2/-3/-1 and
 * never crash; signed spends must be well-formed (51 witness items).
 *
 * Build: g++ -O1 -g -fsanitize=address,undefined -std=gnu++17 -pthread -I.. \
 *        test_hit_sign.c ../pqsb_hash.c ../pqsb_u256.c ../pqsb_lock.c \
 *        ../pqsb_wallet.c ../pqsb_solver.cpp -o test_hit_sign
 * Run:  ./test_hit_sign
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
static int signed_n = 0, badhit_n = 0, modelfail_n = 0, hits_seen = 0;
#define CHECK(cond, msg) do { if (cond) printf("ok   %s\n", msg); else { printf("FAIL %s\n", msg); fails++; } } while (0)

int main(void) {
    uint8_t funding_txid[32];
    for (int i = 0; i < 32; i++) funding_txid[i] = (uint8_t)(0x11 + i);
    uint8_t dest[25] = {0x76, 0xa9, 0x14, 0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x00,0x11,0x22,0x33,0x88,0xac};
    uint8_t chg[34] = {0x00, 0x20};
    for (int i = 0; i < 32; i++) chg[2+i] = (uint8_t)(0x77 + i);

    const uint32_t JOB_START = 500000000u;
    const uint64_t JOB_COUNT = 1ULL << 29;
    const uint64_t CHUNK = 16000000ULL;

    for (int li = 0; li < 2; li++) {
        pqsb_lock lock;
        if (!pqsb_lock_generate(&lock, PQSB_LIMITS80_REAL, 9, 79, 4)) {
            printf("FAIL lock %d did not generate\n", li); fails++; continue;
        }
        uint8_t secret[PQSB_WALLET_SECRET_LEN];
        for (int j = 0; j < 79; j++) u256_to_bytes_be(&lock.s[j], secret + 32 * j);
        u256_to_bytes_be(&lock.key, secret + 32 * 79);
        char addr[128];
        pqsb_p2wsh_address("main", lock.script, lock.script_len, addr, sizeof addr);
        printf("lock %d: %s\n", li, addr); fflush(stdout);

        uint32_t seqs[2] = {1, 13};
        for (int si = 0; si < 2; si++) {
            uint32_t seq = seqs[si];
            uint8_t job[16384]; size_t job_len = 0;
            int jrc = pqsb_wallet_build_job_limits(secret, sizeof secret,
                funding_txid, 0, 50000, dest, sizeof dest, 30000,
                chg, sizeof chg, 18000, 0x80000000u | seq, JOB_START, JOB_COUNT,
                job, sizeof job, &job_len, PQSB_LIMITS80_REAL);
            if (jrc != 0 || job_len == 0) {
                printf("FAIL lock %d seq %u job build rc=%d\n", li, seq, jrc); fails++; continue;
            }
            char jobpath[64]; snprintf(jobpath, sizeof jobpath, "/tmp/hit_sign_%d_%u.job", li, seq);
            FILE *jf = fopen(jobpath, "wb"); fwrite(job, 1, job_len, jf); fclose(jf);
            if (!pqsb_job_validate(job, job_len)) {
                printf("FAIL lock %d seq %u job invalid\n", li, seq); fails++; continue;
            }
            uint64_t from = 0;
            int hits_this_seq = 0;
            for (int chunk = 0; chunk < 12 && hits_this_seq < 5; chunk++) {
                pqsb_solve_result r;
                int rc = pqsb_solve(jobpath, from, CHUNK, 4,
                    "/tmp/hit_sign_out.txt", "/tmp/hit_sign_err.txt", &r);
                if (rc != 0 || r.rc != 0) {
                    printf("FAIL lock %d seq %u chunk %d solver rc=%d/%d\n", li, seq, chunk, rc, r.rc);
                    fails++; break;
                }
                from += r.searched;
                printf("  lock %d seq %u chunk %d: searched=%llu hits=%d locktime=%u\n",
                       li, seq, chunk, (unsigned long long)r.searched, r.hits, r.hit_locktime);
                fflush(stdout);
                if (r.hits > 0) {
                    hits_seen++; hits_this_seq++;
                    uint32_t lt = r.hit_locktime;
                    uint8_t raw[8192]; size_t raw_len = 0;
                    int src = pqsb_wallet_sign_spend_limits(secret, sizeof secret,
                        funding_txid, 0, 50000, dest, sizeof dest, 30000,
                        chg, sizeof chg, 18000, 0x80000000u | seq, lt,
                        raw, sizeof raw, &raw_len, PQSB_LIMITS80_REAL);
                    printf("    HIT locktime %u seq %u -> sign rc=%d raw_len=%zu\n", lt, seq, src, raw_len);
                    fflush(stdout);
                    if (src == 0) {
                        signed_n++;
                        /* witness item count must be 51: walk the tx */
                        size_t at = 6;
                        if (raw_len < 10 || raw[4] != 0 || raw[5] != 1) {
                            printf("FAIL lock %d seq %u HIT %u: bad segwit header\n", li, seq, lt); fails++;
                        } else {
                            at++; /* vin count */
                            at += 36; at++; at += 4; /* outpoint, script len, seq */
                            int nout = raw[at++];
                            for (int i = 0; i < nout; i++) { at += 8; size_t sl = raw[at++]; at += sl; }
                            int nwit = raw[at++];
                            if (nwit != 51) {
                                printf("FAIL lock %d seq %u HIT %u: witness items %d != 51\n", li, seq, lt, nwit); fails++;
                            }
                        }
                        /* resume past this HIT like the app does on a
                         * bad HIT, and keep searching the same sequence */
                        from = (uint64_t)(lt - JOB_START) + 1;
                    } else if (src == -2) {
                        badhit_n++;
                        from = (uint64_t)(lt - JOB_START) + 1;
                    } else if (src == -3) {
                        modelfail_n++;
                        printf("FAIL lock %d seq %u HIT %u: model/serialize failure (-3)\n", li, seq, lt);
                        fails++;
                        from = (uint64_t)(lt - JOB_START) + 1;
                    } else {
                        printf("FAIL lock %d seq %u HIT %u: unexpected sign rc=%d\n", li, seq, lt, src);
                        fails++;
                        from = (uint64_t)(lt - JOB_START) + 1;
                    }
                    if (from >= JOB_COUNT) break;
                }
                if (from >= JOB_COUNT) break;
            }
            printf("  lock %d seq %u: %d HIT(s) signed-or-skipped this sequence\n", li, seq, hits_this_seq);
            fflush(stdout);
        }
        pqsb_lock_wipe(&lock);
    }
    printf("HITs seen: %d (signed=%d badHit(-2)=%d modelFail(-3)=%d)\n",
           hits_seen, signed_n, badhit_n, modelfail_n);
    CHECK(hits_seen > 0, "solver reported at least one HIT to sign");
    CHECK(signed_n > 0, "at least one solver HIT signed cleanly");
    if (fails == 0) printf("RESULT: ALL PASS\n");
    else printf("RESULT: %d FAILURES\n", fails);
    return fails ? 1 : 0;
}
