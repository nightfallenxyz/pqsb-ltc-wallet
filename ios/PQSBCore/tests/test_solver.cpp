/* Host test for the solver wrapper (pqsb_solver.cpp).
 * Runs the vendored CPU solver in-process on a job file built by the C
 * lock code and checks it reports the known HIT.
 * Build: g++ -O2 -std=gnu++17 -pthread -I.. test_solver.cpp ../pqsb_hash.c ../pqsb_u256.c ../pqsb_lock.c ../pqsb_solver.cpp -o test_solver
 * Run:  ./test_solver /tmp/cjob50000.job 500000124
 */
#include <cstdio>
#include <cstring>
#include <cstdint>
#include <cstdlib>
#include "../pqsb_solver.h"

int main(int argc, char **argv) {
    if (argc < 3) { fprintf(stderr, "usage: test_solver <job> <expected-locktime>\n"); return 2; }
    FILE *f = fopen(argv[1], "rb");
    if (!f) { fprintf(stderr, "cannot open %s\n", argv[1]); return 2; }
    fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET);
    uint8_t *job = new uint8_t[n];
    if (fread(job, 1, n, f) != (size_t)n) { fclose(f); return 2; }
    fclose(f);
    int fails = 0;
    printf("job validate: %s\n", pqsb_job_validate(job, n) ? "ok" : "FAIL");
    if (!pqsb_job_validate(job, n)) fails++;
    delete[] job;

    uint32_t expect = (uint32_t)strtoul(argv[2], NULL, 10);
    pqsb_solve_result r;
    int rc = pqsb_solve(argv[1], 0, 0, 4, "/tmp/solver_out.txt", "/tmp/solver_err.txt", &r);
    printf("pqsb_solve rc=%d solver_rc=%d searched=%llu seconds=%.2f hits=%d hit_locktime=%u\n",
           rc, r.rc, (unsigned long long)r.searched, r.seconds, r.hits, r.hit_locktime);
    if (rc != 0) { printf("FAIL wrapper returned %d\n", rc); fails++; }
    if (r.rc != 0) { printf("FAIL solver rc %d\n", r.rc); fails++; }
    if (r.hits != 1) { printf("FAIL expected 1 hit\n"); fails++; }
    if (r.hit_locktime != expect) { printf("FAIL hit locktime %u != expected %u\n", r.hit_locktime, expect); fails++; }
    else printf("ok   HIT locktime matches the known solution\n");

    /* Chunked run: limit to 1M tries, then resume with --from. */
    /* Chunked run: the known solution is at offset 124, inside the first
     * 1M tries, so chunk1 must already find it; resuming past it finds a
     * second valid solution (the puzzle can have several) — the point here
     * is that --from resume works and the wrapper survives a second call
     * in the same process. */
    pqsb_solve_result r1, r2;
    pqsb_solve(argv[1], 0, 1000000, 4, "/tmp/solver_out1.txt", "/tmp/solver_err1.txt", &r1);
    printf("chunk1: searched=%llu hits=%d hit_locktime=%u\n", (unsigned long long)r1.searched, r1.hits, r1.hit_locktime);
    if (r1.searched != 1000000) { printf("FAIL chunk1 searched %llu != 1000000\n", (unsigned long long)r1.searched); fails++; }
    if (r1.hits != 1 || r1.hit_locktime != expect) { printf("FAIL chunk1 did not find the HIT\n"); fails++; }
    else printf("ok   chunk1 finds the HIT within its limit\n");
    pqsb_solve(argv[1], r1.searched, 0, 4, "/tmp/solver_out2.txt", "/tmp/solver_err2.txt", &r2);
    printf("chunk2 (resumed past the first HIT): searched=%llu hits=%d hit_locktime=%u\n",
           (unsigned long long)r2.searched, r2.hits, r2.hit_locktime);
    if (r2.rc != 0 || r2.hits != 1) { printf("FAIL resumed run did not complete cleanly\n"); fails++; }
    else printf("ok   chunked resume works in the same process (second HIT at %u)\n", r2.hit_locktime);

    printf(fails ? "RESULT: %d FAILURES\n" : "RESULT: ALL PASS\n", fails);
    return fails ? 1 : 0;
}
