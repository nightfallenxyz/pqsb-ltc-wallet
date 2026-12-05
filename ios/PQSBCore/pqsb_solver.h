/* pqsb_solver.h — in-process wrapper around the vendored PQSB CPU solver.
 *
 * The proven solver is search.cu (EspressoSystems/PQSB, ported for Litecoin
 * in ~/workspace/pqsb-ltc/pqsb-ltc-port/implementation-app/solver/). On iOS
 * there is no subprocess, so the solver runs in-process on a background
 * thread: the wrapper renames its main() to pqsb_solver_main(), redirects
 * its stdout/stderr to files in the app sandbox, and parses the HIT/DONE
 * lines it prints.
 *
 * Architecture choice: CPU ARM-SHA, NOT Metal. The Metal path (search.metal)
 * is Mac Apple-Silicon only per the solver README, its host runtime is
 * macOS-specific, and iOS background GPU limits make it riskier. The ARM-SHA
 * CPU build (search_armsha_cpu) already compiles for aarch64, and every
 * iPhone that runs iOS 16 (A11+) has ARMv8 SHA2 instructions. The wrapper
 * enables QSB_ARM_SHA only when the compiler reports __ARM_FEATURE_CRYPTO;
 * otherwise it falls back to the plain CPU build.
 *
 * SAFETY: the vendored solver calls exit(2)/exit(3) on a malformed job file
 * or a bad argument (its die()/check()). That would terminate the app.
 * Mitigate by validating every job with pqsb_job_validate() before calling
 * pqsb_solve(), and only ever passing jobs built by pqsb_job() in this
 * codebase. Do not feed it untrusted job files.
 *
 * Cancellation / resume: the solver has no cancel hook. Run it in chunks
 * with a --limit (e.g. a few million tries per call); check the app's cancel
 * flag between chunks and resume with --from = total searched so far. The
 * HIT locktime it reports is absolute (job start + offset), so resuming
 * does not change the result.
 */
#ifndef PQSB_SOLVER_H
#define PQSB_SOLVER_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint64_t searched;     /* tries searched in this call */
    double seconds;        /* wall time of this call */
    int hits;              /* 0 or 1 (max_hits is 1) */
    uint32_t hit_locktime; /* valid when hits > 0: the winning locktime */
    int rc;                /* the solver's return code (0 = ok) */
} pqsb_solve_result;

/* Validate a job buffer before handing it to the solver: magic, version,
 * mode 4 (pool), sane counts. Returns 1 if it looks like a well-formed
 * mode-4 job, 0 otherwise. This is a structural check only — it does not
 * prove the job will solve. */
int pqsb_job_validate(const uint8_t *job, size_t len);

/* Run the solver on one job file.
 *   job_path  path to a job file written by pqsb_job()
 *   from      offset into the job's search space to start at (0 to start over)
 *   limit     max tries this call (0 = no limit; prefer a bounded chunk)
 *   threads   worker threads (1..16; use the device core count)
 *   out_path  file for the solver's stdout (HIT/DONE lines); NULL = /dev/null
 *   err_path  file for the solver's stderr (progress lines); NULL = /dev/null
 * Returns 0 and fills *result on a clean solver return; -1 on a wrapper
 * error (bad arguments, cannot open the output files). */
int pqsb_solve(const char *job_path, uint64_t from, uint64_t limit, int threads,
               const char *out_path, const char *err_path, pqsb_solve_result *result);

#ifdef __cplusplus
}
#endif

#endif /* PQSB_SOLVER_H */
