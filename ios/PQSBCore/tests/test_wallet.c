/* Host test for the Swift-facing wallet API (pqsb_wallet.c) + solver wrapper.
 * Uses the deterministic vector's scalars+key as the secret blob, builds the
 * job, solves it in-process, signs the spend, and checks the raw tx against
 * Python's serialization (wtxid 0694b795...).
 * Build: g++ -O2 -std=gnu++17 -pthread -I.. test_wallet.c ../pqsb_hash.c ../pqsb_u256.c ../pqsb_lock.c ../pqsb_wallet.c ../pqsb_solver.cpp -o test_wallet
 * Run:  ./test_wallet /tmp/pqsb_vector.json
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "../pqsb_wallet.h"
#include "../pqsb_solver.h"
#include "../pqsb_hash.h"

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
    if (argc < 2) { fprintf(stderr, "usage: test_wallet <vector.json>\n"); return 2; }
    size_t jlen; char *js = read_file(argv[1], &jlen);
    if (!js) return 2;
    int fails = 0;
#define CHECK(cond, msg) do { if (cond) printf("ok   %s\n", msg); else { printf("FAIL %s\n", msg); fails++; } } while (0)

    /* secret blob from the vector: 79 scalars + key */
    uint8_t secret[PQSB_WALLET_SECRET_LEN];
    const char *sc = strstr(js, "\"scalars\":");
    const char *p = strchr(sc, '[');
    int n = 0;
    while (p && n < 79) {
        const char *q = strchr(p, '"'); if (!q) break; q++;
        const char *e = strchr(q, '"'); if (!e) break;
        char hx[80]; size_t hl = (size_t)(e - q); if (hl >= sizeof hx) hl = sizeof hx - 1;
        memcpy(hx, q, hl); hx[hl] = 0;
        unhex(hx, secret + 32 * n, 32); n++;
        const char *close = strchr(e, ']');
        const char *comma = strchr(e, ',');
        if (!comma || (close && comma > close)) break;
        p = comma + 1;
    }
    char keyhx[80]; json_str(js, "key", keyhx, sizeof keyhx);
    unhex(keyhx, secret + 32 * 79, 32);

    /* 1. address from the secret blob */
    char addr[128];
    int rc = pqsb_wallet_lock_address(secret, sizeof secret, addr, sizeof addr, "test");
    CHECK(rc == 0 && strcmp(addr, "tltc1qu03p65lw3m0yqtxpgsvqmzeqqt62ya076j8gjk34j8ur5dpgpj5sjjz0qq") == 0,
          "lock address from secret blob matches the vector");

    /* 2. fresh lock generation */
    char addr2[128]; uint8_t sec2[PQSB_WALLET_SECRET_LEN]; size_t sec2_len = 0;
    rc = pqsb_wallet_new_lock(addr2, sizeof addr2, sec2, &sec2_len, "test");
    CHECK(rc == 0 && sec2_len == PQSB_WALLET_SECRET_LEN, "fresh lock generates");
    printf("     fresh testnet vault: %s\n", addr2);
    char addr2b[128];
    rc = pqsb_wallet_lock_address(sec2, sec2_len, addr2b, sizeof addr2b, "test");
    CHECK(rc == 0 && strcmp(addr2, addr2b) == 0, "fresh lock address round-trips from its secret");

    /* 3. build the job for the vector spend: funding ab*32:0, 50000 in,
     * 45000 out to the dummy P2WPKH, no change, sequence 2147483649. */
    uint8_t funding_txid[32]; memset(funding_txid, 0xab, 32);
    uint8_t dest[22]; dest[0] = 0x00; dest[1] = 0x14; memset(dest + 2, 0, 20);
    uint8_t job[16384]; size_t job_len = 0;
    rc = pqsb_wallet_build_job(secret, sizeof secret, funding_txid, 0, 50000,
                               dest, sizeof dest, 45000,
                               NULL, 0, 0, 2147483649, 500000000, 1ULL << 29,
                               job, sizeof job, &job_len);
    CHECK(rc == 0 && job_len == 10350, "job builds (10,350 bytes)");
    CHECK(pqsb_job_validate(job, job_len), "job validates for the solver");

    /* 4. solve in-process, then sign */
    char jobpath[] = "/tmp/wallet_test.job";
    FILE *jf = fopen(jobpath, "wb"); fwrite(job, 1, job_len, jf); fclose(jf);
    pqsb_solve_result r;
    rc = pqsb_solve(jobpath, 0, 0, 4, "/tmp/wallet_solve_out.txt", "/tmp/wallet_solve_err.txt", &r);
    printf("     solve: searched=%llu seconds=%.2f hits=%d locktime=%u\n",
           (unsigned long long)r.searched, r.seconds, r.hits, r.hit_locktime);
    CHECK(rc == 0 && r.hits == 1 && r.hit_locktime == 500000124, "solver finds locktime 500000124");
    uint8_t raw[8192]; size_t raw_len = 0;
    rc = pqsb_wallet_sign_spend(secret, sizeof secret, funding_txid, 0, 50000,
                                dest, sizeof dest, 45000,
                                NULL, 0, 0, 2147483649, r.hit_locktime,
                                raw, sizeof raw, &raw_len);
    CHECK(rc == 0, "sign_spend succeeds (model-checked)");
    printf("     raw tx length: %zu\n", raw_len);
    uint8_t txid[32]; pqsb_sha256d(raw, raw_len, txid);
    char wtxid[65]; for (int i = 0; i < 32; i++) sprintf(wtxid + 2*i, "%02x", txid[31-i]);
    printf("     spend wtxid: %s\n", wtxid);
    CHECK(strcmp(wtxid, "0694b795d585948467bee6a426b3f5b7ff8e0df5524dba33a71fb660d9e1d59c") == 0,
          "spend wtxid matches Python");

    /* 5. sign with a wrong locktime must fail, not produce a bad tx */
    rc = pqsb_wallet_sign_spend(secret, sizeof secret, funding_txid, 0, 50000,
                                dest, sizeof dest, 45000,
                                NULL, 0, 0, 2147483649, 500000125,
                                raw, sizeof raw, &raw_len);
    CHECK(rc == -2, "wrong locktime refuses to sign");

    printf(fails ? "RESULT: %d FAILURES\n" : "RESULT: ALL PASS\n", fails);
    free(js);
    return fails ? 1 : 0;
}
