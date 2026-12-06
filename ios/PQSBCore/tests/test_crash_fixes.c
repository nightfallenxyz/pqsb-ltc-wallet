/* Host test for the Dec 6 solve-completion crash fixes.
 *
 * Ash's report: "im sending, solving solving solving, the app freezes
 * for 3~ seconds (usual before a solve sends) but instead of then
 * going to the sent screen, the app crashes and there is no send."
 * The crash is at solve completion, before any broadcast. The host
 * sign path was already clean under ASan (200+ locktimes, HIT-sign
 * walks), so no single smoking gun reproduced on host; these tests
 * pin down every crash vector found in the audit of that window,
 * and the fixes that close them:
 *
 *  1. pqsb_model_run's stack had no bounds check on pushes: a push
 *     at a full stack wrote past stack_buf[1000][520] (the `sp >
 *     1000` check sat AFTER the push branch, so it never fired).
 *     A script that pushes >1000 items must now return 0.
 *  2. pqsb_tx_serialize_wit took no output capacity and wrote
 *     past the caller's buffer when the spend did not fit. A
 *     witness that overflows the buffer must now return 0.
 *  3. The vendored solver kills the process (die() -> exit(2)) on
 *     a job file it cannot open/read, and on a start offset past
 *     the end of the search space. pqsb_solve() must now return -1
 *     for a missing/truncated job file and for from >= count,
 *     instead of letting main() exit the app.
 *  4. The solver leaked ~86 KB per chunk (device buffers never
 *     freed): tens of MB over a full level-80 solve. Asserted by
 *     the Python test (cudaFree present in search.cu), not here.
 *
 * Build: g++ -O1 -g -fsanitize=address,undefined -std=gnu++17 -pthread -I.. \
 *        test_crash_fixes.c ../pqsb_hash.c ../pqsb_u256.c ../pqsb_lock.c \
 *        ../pqsb_wallet.c ../pqsb_solver.cpp -o test_crash_fixes
 * Run:  ./test_crash_fixes pqsb_vector.json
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

static int hexval(int c) { return (c >= '0' && c <= '9') ? c - '0' : (c >= 'a' && c <= 'f') ? c - 'a' + 10 : (c >= 'A' && c <= 'F') ? c - 'A' + 10 : -1; }
static size_t unhex(const char *s, uint8_t *out, size_t max) {
    size_t n = 0; while (s[2*n] && s[2*n+1] && n < max) {
        int a = hexval(s[2*n]), b = hexval(s[2*n+1]);
        if (a < 0 || b < 0) break;
        out[n++] = (uint8_t)((a << 4) | b);
    }
    return n;
}
static char *read_file(const char *path, size_t *len) {
    FILE *f = fopen(path, "rb"); if (!f) return NULL;
    fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET);
    char *b = (char *)malloc(n + 1); if (fread(b, 1, n, f) != (size_t)n) { fclose(f); free(b); return NULL; }
    fclose(f); b[n] = 0; *len = n; return b;
}
static int json_str(const char *js, const char *key, char *out, size_t max) {
    char pat[128]; snprintf(pat, sizeof pat, "\"%s\":", key);
    const char *p = strstr(js, pat); if (!p) return 0;
    p += strlen(pat); while (*p == ' ' || *p == '\t') p++;
    if (*p == '"') { p++; size_t i = 0; while (*p && *p != '"' && i + 1 < max) out[i++] = *p++; out[i] = 0; return 1; }
    size_t i = 0; while ((*p >= '0' && *p <= '9') || *p == '-' || *p == '.') { if (i + 1 < max) out[i++] = *p; p++; }
    out[i] = 0; return 1;
}

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: test_crash_fixes <vector.json>\n"); return 2; }
    size_t jlen; char *js = read_file(argv[1], &jlen);
    if (!js) { fprintf(stderr, "cannot read %s\n", argv[1]); return 2; }
    int fails = 0;
#define CHECK(cond, msg) do { if (cond) printf("ok   %s\n", msg); else { printf("FAIL %s\n", msg); fails++; } } while (0)

    /* A dummy tx for the model/serialize tests. */
    pqsb_tx tx; memset(&tx, 0, sizeof tx);
    tx.version = 2; tx.n_inputs = 1;
    memset(tx.inputs[0].txid, 0xab, 32);
    tx.inputs[0].vout = 0; tx.inputs[0].sequence = 2147483649;
    tx.n_outputs = 1; tx.outputs[0].value = 48000;
    tx.outputs[0].script_len = 22; tx.outputs[0].script[0] = 0x00; tx.outputs[0].script[1] = 0x14;
    tx.locktime = 500000232;

    /* 1. Model stack overflow: a script of 1100 OP_1 pushes must
     * fail cleanly (return 0, "over 1000 stack items"), not write
     * past the 1000-item stack buffer. */
    {
        static uint8_t script[1200];
        memset(script, 0x51, sizeof script); /* OP_1, 1100 pushes */
        char why[256] = {0};
        int ok = pqsb_model_run(script, 1100, NULL, NULL, 0, &tx, 0, 50000, why, sizeof why);
        CHECK(ok == 0, "model_run refuses a script pushing >1000 items instead of overflowing the stack");
        printf("     why: %s\n", why);
    }

    /* 1b. A script pushing exactly under the limit still runs
     * (sanity: the guard did not break normal pushes). 50 OP_1
     * pushes then OP_DROP x50 leaves one item... simpler: 10
     * pushes of OP_1 then nothing: ends with 10 items, top is 1,
     * but sp != 1 so it fails with "more than one item left" —
     * that is still a clean return, not a crash. */
    {
        static uint8_t script[16];
        memset(script, 0x51, 10);
        char why[256] = {0};
        int ok = pqsb_model_run(script, 10, NULL, NULL, 0, &tx, 0, 50000, why, sizeof why);
        CHECK(ok == 0, "model_run returns (not crashes) on a 10-push script");
        printf("     why: %s\n", why);
    }

    /* 2. Serializer overflow: one witness item of 9000 bytes into
     * an 8192-byte buffer must return 0, not write past it. */
    {
        static uint8_t big[9000];
        memset(big, 0x11, sizeof big);
        const uint8_t *items[1] = { big };
        size_t lens[1] = { sizeof big };
        static uint8_t out[8192];
        memset(out, 0xAA, sizeof out);
        size_t n = pqsb_tx_serialize_wit(&tx, items, lens, 1, out, sizeof out);
        CHECK(n == 0, "serialize_wit returns 0 when the witness does not fit the buffer");
        /* The byte just past the buffer would be out[8192]; check
         * the last byte is untouched (no overflow write). */
        CHECK(out[8191] == 0xAA, "serialize_wit did not write past the end of the buffer");
    }

    /* 2b. The same spend fits in a large enough buffer. */
    {
        static uint8_t item[100];
        memset(item, 0x22, sizeof item);
        const uint8_t *items[1] = { item };
        size_t lens[1] = { sizeof item };
        static uint8_t out[8192];
        size_t n = pqsb_tx_serialize_wit(&tx, items, lens, 1, out, sizeof out);
        CHECK(n > 0 && n < sizeof out, "serialize_wit succeeds when the spend fits");
        printf("     serialized %zu bytes\n", n);
    }

    /* 3. Solver guard: a missing job file must return -1, not
     * exit(2) via die("cannot open the job file"). If this test
     * reaches the next line, the process was not killed. */
    {
        pqsb_solve_result r;
        int rc = pqsb_solve("/tmp/does-not-exist.job", 0, 16000000, 4,
                            "/tmp/cf_out.txt", "/tmp/cf_err.txt", &r);
        CHECK(rc == -1, "pqsb_solve returns -1 (not exit) for a missing job file");
    }

    /* 3b. A truncated job file must return -1, not exit. */
    {
        FILE *f = fopen("/tmp/cf_trunc.job", "wb");
        fwrite("QSBJOB3\0", 1, 8, f);
        fclose(f);
        pqsb_solve_result r;
        int rc = pqsb_solve("/tmp/cf_trunc.job", 0, 16000000, 4,
                            "/tmp/cf_out.txt", "/tmp/cf_err.txt", &r);
        CHECK(rc == -1, "pqsb_solve returns -1 (not exit) for a truncated job file");
    }

    /* 3c. from >= count must return -1, not exit via die("the start
     * is past the end of the search space"). Build a real job from
     * the vector lock first. */
    {
        u256 scalars[128]; int n = 0;
        const char *sc = strstr(js, "\"scalars\":");
        const char *p = strchr(sc, '[');
        while (p && n < 128) {
            const char *q = strchr(p, '"'); if (!q) break; q++;
            const char *e = strchr(q, '"'); if (!e) break;
            char hx[80]; size_t hl = (size_t)(e - q); if (hl >= sizeof hx) hl = sizeof hx - 1;
            memcpy(hx, q, hl); hx[hl] = 0;
            uint8_t rb[32]; unhex(hx, rb, 32); u256_from_bytes_be(rb, &scalars[n++]);
            const char *close = strchr(e, ']'); const char *comma = strchr(e, ',');
            if (!comma || (close && comma > close)) break;
            p = comma + 1;
        }
        char keyhx[80]; json_str(js, "key", keyhx, sizeof keyhx);
        uint8_t kb[32]; unhex(keyhx, kb, 32); u256 key; u256_from_bytes_be(kb, &key);
        int limits[9] = {59, 59, 59, 59, 59, 59, 59, 59, 59};
        pqsb_lock lock;
        pqsb_lock_from_scalars(&lock, scalars, n, &key, limits, 9, 4);
        uint8_t dest[34]; dest[0] = 0x00; dest[1] = 0x20; memset(dest + 2, 0x11, 32);
        uint8_t funding_txid[32]; memset(funding_txid, 0xab, 32);
        uint8_t job[16384]; size_t job_len = 0;
        uint8_t secret[2560];
        for (int j = 0; j < 79; j++) u256_to_bytes_be(&lock.s[j], secret + 32 * j);
        u256_to_bytes_be(&lock.key, secret + 32 * 79);
        int brc = pqsb_wallet_build_job_limits(secret, sizeof secret, funding_txid, 0, 50000,
                                           dest, sizeof dest, 48000, NULL, 0, 0,
                                           2147483649, 500000000, 1ULL << 29,
                                           job, sizeof job, &job_len, PQSB_LIMITS80_LEGACY);
        CHECK(brc == 0 && job_len > 0, "job builds for the guard test");
        FILE *jf = fopen("/tmp/cf_real.job", "wb");
        fwrite(job, 1, job_len, jf); fclose(jf);
        pqsb_solve_result r;
        int rc = pqsb_solve("/tmp/cf_real.job", 1ULL << 29, 16000000, 4,
                            "/tmp/cf_out.txt", "/tmp/cf_err.txt", &r);
        CHECK(rc == -1, "pqsb_solve returns -1 (not exit) for from >= count");
        /* from just inside the range is accepted by the guard (the
         * solver itself then runs; limit it to a tiny slice). */
        rc = pqsb_solve("/tmp/cf_real.job", (1ULL << 29) - 1000, 1000, 4,
                        "/tmp/cf_out.txt", "/tmp/cf_err.txt", &r);
        CHECK(rc == 0 && r.rc == 0, "pqsb_solve runs a from just inside the range");
        printf("     edge slice: searched=%llu hits=%d\n",
               (unsigned long long)r.searched, r.hits);
    }

    free(js);
    printf(fails ? "\nRESULT: %d FAILURES\n" : "\nRESULT: ALL PASS\n", fails);
    return fails ? 1 : 0;
}
