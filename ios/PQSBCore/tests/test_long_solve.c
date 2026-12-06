/* Long level-80 solve->sign reproduction for the Dec 6 sign crash.
 *
 * A real level-80 lock's solver HITs are rare (~1 per billions of
 * tries), so this driver searches up to N sequences of 2^29 tries in
 * 16M-try chunks (the app's chunk size) until the FIRST solver HIT,
 * then signs it via pqsb_wallet_sign_spend_limits and verifies the
 * witness (51 items). Any crash (ASan/UBSan) or unexpected rc is a
 * failure. This is the exact path Ash's phone takes at 13-14
 * sequences; it just runs slower on this VM.
 *
 * Build (SHA-NI for speed): g++ -O2 -std=gnu++17 -pthread \
 *   -DQSB_X86_SHA -msha -msse4.1 -I.. test_long_solve.c ../pqsb_hash.c \
 *   ../pqsb_u256.c ../pqsb_lock.c ../pqsb_wallet.c ../pqsb_solver.cpp \
 *   -o test_long_solve
 * Run: ./test_long_solve <sequence> <max_sequences>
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

int main(int argc, char **argv) {
    uint32_t seq = argc > 1 ? (uint32_t)atoi(argv[1]) : 13;
    int max_seq = argc > 2 ? atoi(argv[2]) : 14;
    const uint32_t JOB_START = 500000000u;
    const uint64_t JOB_COUNT = 1ULL << 29;
    const uint64_t CHUNK = 16000000ULL;

    uint8_t funding_txid[32];
    for (int i = 0; i < 32; i++) funding_txid[i] = (uint8_t)(0x11 + i);
    uint8_t dest[25] = {0x76, 0xa9, 0x14, 0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x00,0x11,0x22,0x33,0x88,0xac};
    uint8_t chg[34] = {0x00, 0x20};
    for (int i = 0; i < 32; i++) chg[2+i] = (uint8_t)(0x77 + i);

    pqsb_lock lock;
    if (!pqsb_lock_generate(&lock, PQSB_LIMITS80_REAL, 9, 79, 4)) {
        printf("FAIL lock did not generate\n"); return 1;
    }
    uint8_t secret[PQSB_WALLET_SECRET_LEN];
    for (int j = 0; j < 79; j++) u256_to_bytes_be(&lock.s[j], secret + 32 * j);
    u256_to_bytes_be(&lock.key, secret + 32 * 79);
    char addr[128];
    pqsb_p2wsh_address("main", lock.script, lock.script_len, addr, sizeof addr);
    printf("lock: %s seq=%u max_sequences=%d\n", addr, seq, max_seq);
    fflush(stdout);

    for (int s = 0; s < max_seq; s++) {
        uint32_t cur = seq + s;
        uint8_t job[16384]; size_t job_len = 0;
        int jrc = pqsb_wallet_build_job_limits(secret, sizeof secret,
            funding_txid, 0, 50000, dest, sizeof dest, 30000,
            chg, sizeof chg, 18000, 0x80000000u | cur, JOB_START, JOB_COUNT,
            job, sizeof job, &job_len, PQSB_LIMITS80_REAL);
        if (jrc != 0) { printf("FAIL job build rc=%d seq=%u\n", jrc, cur); return 1; }
        char jobpath[64]; snprintf(jobpath, sizeof jobpath, "/tmp/long_solve_%u.job", cur);
        FILE *jf = fopen(jobpath, "wb"); fwrite(job, 1, job_len, jf); fclose(jf);
        uint64_t from = 0;
        while (from < JOB_COUNT) {
            pqsb_solve_result r;
            int rc = pqsb_solve(jobpath, from, CHUNK, 4,
                "/tmp/long_solve_out.txt", "/tmp/long_solve_err.txt", &r);
            if (rc != 0 || r.rc != 0) { printf("FAIL solver rc=%d/%d seq=%u from=%llu\n", rc, r.rc, cur, (unsigned long long)from); return 1; }
            from += r.searched;
            printf("seq %u: searched total=%llu hits=%d locktime=%u\n", cur, (unsigned long long)from, r.hits, r.hit_locktime);
            fflush(stdout);
            if (r.hits > 0) {
                uint32_t lt = r.hit_locktime;
                uint8_t raw[8192]; size_t raw_len = 0;
                int src = pqsb_wallet_sign_spend_limits(secret, sizeof secret,
                    funding_txid, 0, 50000, dest, sizeof dest, 30000,
                    chg, sizeof chg, 18000, 0x80000000u | cur, lt,
                    raw, sizeof raw, &raw_len, PQSB_LIMITS80_REAL);
                printf("HIT seq %u locktime %u -> sign rc=%d raw_len=%zu\n", cur, lt, src, raw_len);
                fflush(stdout);
                if (src == 0) {
                    size_t at = 7; at += 36; at++; at += 4;
                    int nout = raw[at++];
                    for (int i = 0; i < nout; i++) { at += 8; size_t sl = raw[at++]; at += sl; }
                    int nwit = raw[at++];
                    printf("witness items=%d\n", nwit);
                    printf("RESULT: HIT SIGNED (rc=0, %d witness items) after seq %u\n", nwit, cur);
                    return nwit == 51 ? 0 : 1;
                } else if (src == -2) {
                    printf("RESULT: HIT was bad (-2), resumed past it (no crash)\n");
                    from = (uint64_t)(lt - JOB_START) + 1;
                } else {
                    printf("FAIL unexpected sign rc=%d\n", src); return 1;
                }
            }
        }
        printf("seq %u exhausted, moving to next sequence\n", cur); fflush(stdout);
    }
    printf("RESULT: no HIT in %d sequences (search exhausted)\n", max_seq);
    return 2;
}
