/* Host stress test for the Dec 6 resume-after-failed-sign path.
 *
 * Ash's recording shows the flow that precedes the crash: the solve
 * finds a HIT around section 5, the UI flashes "Signing...", the
 * sign/verification fails, and the search resumes instead of
 * sending. It then runs on to 13-14 sections and crashes at the
 * next HIT's signing. This test drives the app's exact loop at
 * scale — solver chunk -> HIT -> sign -> resume just past the HIT
 * (whether it signed or failed try_tx) — and watches for anything
 * that accumulates across resumes: RSS growth, thread growth, a
 * crash, or a sign that stops returning clean codes.
 *
 * A legacy all-59 lock is used on purpose: its HITs come every
 * ~500K tries, so hundreds of chunk/HIT/sign/resume cycles run in
 * minutes. The resume mechanics (offset accounting, job reuse,
 * solver re-invocation, sign at the HIT) are identical for a real
 * level-80 lock; only the HIT rate differs. A real level-80 lock
 * would need billions of tries per HIT on this host (see
 * test_long_solve.c: 7.5B tries, 0 HITs).
 *
 * Build: g++ -O1 -g -fsanitize=address,undefined -std=gnu++17 -pthread -I.. \
 *        test_resume_stress.c ../pqsb_hash.c ../pqsb_u256.c ../pqsb_lock.c \
 *        ../pqsb_wallet.c ../pqsb_solver.cpp -o test_resume_stress
 * Run:   ASAN_OPTIONS=detect_leaks=0 ./test_resume_stress [iterations]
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

static long read_rss_kb(void) {
    /* /proc/self/statm: field 1 is total size, field 2 is resident.
     * (Field 1 under ASan is the shadow mapping — tens of petabytes
     * — so the resident field is the one that measures a leak.) */
    FILE *f = fopen("/proc/self/statm", "r");
    if (!f) return -1;
    long size_pages = 0, rss_pages = 0;
    if (fscanf(f, "%ld %ld", &size_pages, &rss_pages) != 2) { fclose(f); return -1; }
    fclose(f);
    (void)size_pages;
    return rss_pages * 4; /* 4 KB pages */
}

static int read_threads(void) {
    FILE *f = fopen("/proc/self/status", "r");
    if (!f) return -1;
    char line[256]; int n = -1;
    while (fgets(line, sizeof line, f))
        if (sscanf(line, "Threads: %d", &n) == 1) break;
    fclose(f);
    return n;
}

int main(int argc, char **argv) {
    int iters = argc > 1 ? atoi(argv[1]) : 500;
    const uint32_t JOB_START = 500000000u;
    const uint64_t JOB_COUNT = 1ULL << 29;
    const uint64_t CHUNK = 16000000ULL;

    uint8_t funding_txid[32];
    memset(funding_txid, 0xab, 32);
    uint8_t dest[22] = {0x00, 0x14};
    uint8_t chg[34] = {0x00, 0x20};
    for (int i = 0; i < 32; i++) chg[2+i] = (uint8_t)(0x77 + i);

    /* Legacy all-59 lock: fast HITs, same resume mechanics. */
    pqsb_lock lock;
    if (!pqsb_lock_generate(&lock, PQSB_LIMITS80_LEGACY, 9, 79, 4)) {
        printf("FAIL lock did not generate\n"); return 1;
    }
    uint8_t secret[PQSB_WALLET_SECRET_LEN];
    for (int j = 0; j < 79; j++) u256_to_bytes_be(&lock.s[j], secret + 32 * j);
    u256_to_bytes_be(&lock.key, secret + 32 * 79);
    char addr[128];
    pqsb_p2wsh_address("main", lock.script, lock.script_len, addr, sizeof addr);
    printf("lock: %s (legacy, fast HITs)\n", addr); fflush(stdout);

    uint8_t job[16384]; size_t job_len = 0;
    int jrc = pqsb_wallet_build_job_limits(secret, sizeof secret,
        funding_txid, 0, 50000, dest, sizeof dest, 48000,
        NULL, 0, 0, 0x80000001, JOB_START, JOB_COUNT,
        job, sizeof job, &job_len, PQSB_LIMITS80_LEGACY);
    if (jrc != 0) { printf("FAIL job build rc=%d\n", jrc); return 1; }
    FILE *jf = fopen("/tmp/resume_stress.job", "wb"); fwrite(job, 1, job_len, jf); fclose(jf);

    uint64_t from = 0;
    int hits = 0, signed_n = 0, badhit_n = 0, modelfail_n = 0, other_n = 0;
    long rss0 = read_rss_kb();
    int th0 = read_threads();
    printf("start: rss=%ld KB threads=%d\n", rss0, th0); fflush(stdout);
    for (int i = 0; i < iters; i++) {
        if (from >= JOB_COUNT) from = 0; /* wrap: keep stressing resumes */
        pqsb_solve_result r;
        int rc = pqsb_solve("/tmp/resume_stress.job", from, CHUNK, 4,
            "/tmp/resume_stress_out.txt", "/tmp/resume_stress_err.txt", &r);
        if (rc != 0 || r.rc != 0) {
            printf("FAIL iter %d solver rc=%d/%d from=%llu\n", i, rc, r.rc, (unsigned long long)from);
            return 1;
        }
        from += r.searched;
        if (r.hits > 0) {
            hits++;
            uint32_t lt = r.hit_locktime;
            uint8_t raw[8192]; size_t raw_len = 0;
            int src = pqsb_wallet_sign_spend_limits(secret, sizeof secret,
                funding_txid, 0, 50000, dest, sizeof dest, 48000,
                NULL, 0, 0, 0x80000001, lt,
                raw, sizeof raw, &raw_len, PQSB_LIMITS80_LEGACY);
            if (src == 0) signed_n++;
            else if (src == -2) badhit_n++;
            else if (src == -3) modelfail_n++;
            else { other_n++; printf("FAIL iter %d HIT %u unexpected sign rc=%d\n", i, lt, src); return 1; }
            /* Resume just past the HIT, exactly like the app. */
            from = (uint64_t)(lt - JOB_START) + 1;
        }
        if ((i + 1) % 50 == 0) {
            printf("iter %d: hits=%d signed=%d badHit=%d modelFail=%d rss=%ld KB threads=%d\n",
                   i + 1, hits, signed_n, badhit_n, modelfail_n, read_rss_kb(), read_threads());
            fflush(stdout);
        }
    }
    long rss1 = read_rss_kb();
    int th1 = read_threads();
    printf("end: hits=%d signed=%d badHit=%d modelFail=%d other=%d rss=%ld KB (delta %+ld) threads=%d (delta %+d)\n",
           hits, signed_n, badhit_n, modelfail_n, other_n, rss1, rss1 - rss0, th1, th1 - th0);
    int fails = 0;
    if (hits == 0) { printf("FAIL no HIT seen\n"); fails++; }
    if (signed_n == 0) { printf("FAIL no HIT signed\n"); fails++; }
    if (badhit_n == 0) { printf("FAIL no bad HIT seen (resume-after-failure not exercised)\n"); fails++; }
    if (modelfail_n != 0) { printf("FAIL model failures seen: %d\n", modelfail_n); fails++; }
    if (other_n != 0) { printf("FAIL unexpected sign codes: %d\n", other_n); fails++; }
    /* RSS may grow a little from allocator arenas; a leak would grow
     * by megabytes across 500 solver invocations. Allow 5 MB. */
    if (rss1 - rss0 > 5 * 1024) { printf("FAIL RSS grew by %ld KB across %d resumes (leak)\n", rss1 - rss0, iters); fails++; }
    if (th1 != th0) { printf("FAIL thread count changed %d -> %d\n", th0, th1); fails++; }
    if (fails == 0) printf("RESULT: ALL PASS\n");
    else printf("RESULT: %d FAILURES\n", fails);
    return fails ? 1 : 0;
}
