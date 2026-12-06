/* pqsb_solver.cpp — in-process wrapper around the vendored PQSB CPU solver.
 * See pqsb_solver.h for the architecture choice (CPU ARM-SHA, not Metal)
 * and the exit() safety note. */
#include "pqsb_solver.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <unistd.h>

/* The solver's own build flags, as in solver/build.sh for the ARM build.
 * QSB_ARM_SHA only when the target actually has the ARMv8 crypto
 * instructions; every iPhone that runs iOS 16 does, but the plain CPU
 * build is the fallback if a target ever lacks them. */
#if defined(__aarch64__) && defined(__ARM_FEATURE_CRYPTO)
#define QSB_ARM_SHA 1
#endif
#define QSB_HOST_BUILD 1

/* Rename the solver's main() so it can be called in-process. */
#define main pqsb_solver_main
#include "solver/search.cu"
#undef main

extern "C" int pqsb_job_validate(const uint8_t *job, size_t len) {
    if (!job || len < 240) return 0;
    if (memcmp(job, "QSBJOB3\0", 8) != 0) return 0;
    /* header: <4I version/mode/flags..., 200 zero bytes, <IIQ h/start/count */
    uint32_t v0, v1, v2, v3;
    memcpy(&v0, job + 8, 4); memcpy(&v1, job + 12, 4);
    memcpy(&v2, job + 16, 4); memcpy(&v3, job + 20, 4);
    if (v0 != 4 || v1 != 1 || v2 != 0 || v3 != 1) return 0;
    uint32_t h, n, flags;
    uint64_t count;
    memcpy(&h, job + 224, 4);
    memcpy(&count, job + 232, 8);
    memcpy(&n, job + 240, 4);
    memcpy(&flags, job + 244, 4);
    if (h < 1 || h > 32) return 0;
    if (n < 1 || n > 256) return 0;
    if (count == 0 || count > (1ULL << 33)) return 0;
    if (flags != (1 | 4 | 8)) return 0;
    /* the 200-byte gap must be zero (the job builder writes zeros) */
    for (int i = 0; i < 200; i++) if (job[24 + i] != 0) return 0;
    return 1;
}

static int parse_u32_after(const char *line, const char *key, uint32_t *out) {
    const char *p = strstr(line, key);
    if (!p) return 0;
    *out = (uint32_t)strtoul(p + strlen(key), NULL, 10);
    return 1;
}

extern "C" int pqsb_solve(const char *job_path, uint64_t from, uint64_t limit, int threads,
                          const char *out_path, const char *err_path, pqsb_solve_result *result) {
    if (!job_path || !result || threads < 1 || threads > 64) return -1;
    memset(result, 0, sizeof *result);

    /* Guard the vendored solver's process-killing failure modes
     * BEFORE calling it. pqsb_solver_main() calls die() — exit(2) —
     * on a job file it cannot open or read, and on a start offset
     * past the end of the search space; check() calls exit(3) on a
     * failed allocation. In-process, exit() is an instant app death
     * with no error, no "failed" screen, and no broadcast — exactly
     * the Dec 6 crash report (freeze at solve completion, then the
     * app is gone). The job was validated when it was built, so
     * re-validating the file on disk here only fires if the file
     * changed under us (tmp purge, truncated write) — and then a
     * clean -1 beats killing the app: the Swift layer fails the
     * send, the vault stays funded, and the user retries.
     * The job's search count lives at byte offset 232 (see
     * pqsb_job_validate); `from` must be inside [0, count). */
    {
        FILE *jf = fopen(job_path, "rb");
        if (!jf) return -1;
        fseek(jf, 0, SEEK_END);
        long fsize = ftell(jf);
        fseek(jf, 0, SEEK_SET);
        if (fsize < 248) { fclose(jf); return -1; }
        uint8_t *jbuf = (uint8_t *)malloc((size_t)fsize);
        if (!jbuf) { fclose(jf); return -1; }
        size_t got = fread(jbuf, 1, (size_t)fsize, jf);
        fclose(jf);
        if (got != (size_t)fsize || !pqsb_job_validate(jbuf, (size_t)fsize)) {
            free(jbuf);
            return -1;
        }
        uint64_t count = 0;
        memcpy(&count, jbuf + 232, 8);
        free(jbuf);
        if (count == 0 || from >= count) return -1;
    }

    int out_fd = out_path ? open(out_path, O_WRONLY | O_CREAT | O_TRUNC, 0600) : open("/dev/null", O_WRONLY);
    int err_fd = err_path ? open(err_path, O_WRONLY | O_CREAT | O_TRUNC, 0600) : open("/dev/null", O_WRONLY);
    if (out_fd < 0 || err_fd < 0) {
        if (out_fd >= 0) close(out_fd);
        if (err_fd >= 0) close(err_fd);
        return -1;
    }
    fflush(stdout); fflush(stderr);
    int saved_out = dup(STDOUT_FILENO);
    int saved_err = dup(STDERR_FILENO);
    if (saved_out < 0 || saved_err < 0) { close(out_fd); close(err_fd); return -1; }
    dup2(out_fd, STDOUT_FILENO);
    dup2(err_fd, STDERR_FILENO);
    close(out_fd); close(err_fd);

    char from_s[32], limit_s[32], threads_s[32];
    snprintf(from_s, sizeof from_s, "%llu", (unsigned long long)from);
    snprintf(limit_s, sizeof limit_s, "%llu", (unsigned long long)limit);
    snprintf(threads_s, sizeof threads_s, "%d", threads);
    char *argv[] = { (char *)"pqsb-search", (char *)job_path,
                     (char *)"--from", from_s,
                     (char *)"--limit", limit_s,
                     (char *)"--threads", threads_s, NULL };
    int argc = (limit > 0) ? 8 : 6;
    if (limit == 0) {
        /* no --limit: argv without the limit pair */
        argv[4] = (char *)"--threads"; argv[5] = threads_s; argv[6] = NULL;
    }
    int rc = pqsb_solver_main(argc, argv);
    fflush(stdout); fflush(stderr);
    dup2(saved_out, STDOUT_FILENO);
    dup2(saved_err, STDERR_FILENO);
    close(saved_out); close(saved_err);

    result->rc = rc;
    if (rc != 0) return 0; /* solver reported an error; result.rc carries it */

    /* Parse the stdout file for HIT/DONE. */
    if (out_path) {
        FILE *f = fopen(out_path, "r");
        if (f) {
            char line[256];
            while (fgets(line, sizeof line, f)) {
                uint32_t b = 0;
                if (strncmp(line, "HIT b=", 6) == 0 && parse_u32_after(line, "HIT b=", &b)) {
                    result->hits = 1;
                    result->hit_locktime = b;
                } else if (strncmp(line, "DONE ", 5) == 0) {
                    uint64_t s = 0; double sec = 0; int h = 0;
                    if (sscanf(line, "DONE searched=%llu seconds=%lf hits=%d",
                               (unsigned long long *)&s, &sec, &h) >= 1) {
                        result->searched = s;
                        result->seconds = sec;
                        if (h > result->hits) result->hits = h;
                    }
                }
            }
            fclose(f);
        }
    }
    return 0;
}
