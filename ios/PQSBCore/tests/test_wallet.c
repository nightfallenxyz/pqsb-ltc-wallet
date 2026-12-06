/* Host test for the Swift-facing wallet API (pqsb_wallet.c) + solver wrapper.
 * Uses the deterministic vector's scalars+key as the secret blob, builds the
 * job, solves it in-process, signs the spend, and checks the raw tx against
 * Python's serialization.
 *
 * The vector (pqsb_vector.json, in this directory) is a TEST-limits lock
 * (all 59s, PinLock.level(80, test=True)), so every call here uses the
 * *_limits() variants with PQSB_LIMITS80_LEGACY — the plain functions use
 * the real level-80 limits and must NOT reproduce the vector's address.
 * The spend template is fee-2000 (50,000 in, 48,000 out, no change):
 * the wallet API refuses any other fee. Python reference for the
 * sign-at-500000232 check: try_tx returns
 * [(70,1),(56,-1),(3,1),(46,1),(34,1),(22,1),(30,-1),(27,1),(64,1)],
 * model accepts, wtxid a07894589332ac335fcd596a72cb78b1da1bce4f4f400182e5ea7ccb739d50a0.
 * Build: g++ -O2 -std=gnu++17 -pthread -I.. test_wallet.c ../pqsb_hash.c ../pqsb_u256.c ../pqsb_lock.c ../pqsb_wallet.c ../pqsb_solver.cpp -o test_wallet
 * Run:  ./test_wallet pqsb_vector.json
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "../pqsb_wallet.h"
#include "../pqsb_solver.h"
#include "../pqsb_lock.h"
#include "../pqsb_u256.h"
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

    /* 1. address from the secret blob — with the LEGACY (all-59) limits,
     * because the vector lock was made with the test limits. The plain
     * function uses the real limits and must give a DIFFERENT address
     * for the same secret: that is exactly why legacy vaults need their
     * own limits stored with them. */
    char addr[128];
    int rc = pqsb_wallet_lock_address_limits(secret, sizeof secret, addr, sizeof addr, "test", PQSB_LIMITS80_LEGACY);
    CHECK(rc == 0 && strcmp(addr, "tltc1q9aef4wu7vcnrcczc70plfe2uzj5g2xlg8pmwmlqtm7y26sgjw6wsugwfdq") == 0,
          "lock address from secret blob matches the vector (legacy limits)");
    char addr_real[128];
    rc = pqsb_wallet_lock_address(secret, sizeof secret, addr_real, sizeof addr_real, "test");
    CHECK(rc == 0 && strcmp(addr_real, addr) != 0,
          "same secret under real limits is a different address (limits matter)");

    /* 2. fresh lock generation (plain = real limits) */
    char addr2[128]; uint8_t sec2[PQSB_WALLET_SECRET_LEN]; size_t sec2_len = 0;
    rc = pqsb_wallet_new_lock(addr2, sizeof addr2, sec2, &sec2_len, "test");
    CHECK(rc == 0 && sec2_len == PQSB_WALLET_SECRET_LEN, "fresh lock generates");
    printf("     fresh testnet vault: %s\n", addr2);
    char addr2b[128];
    rc = pqsb_wallet_lock_address(sec2, sec2_len, addr2b, sizeof addr2b, "test");
    CHECK(rc == 0 && strcmp(addr2, addr2b) == 0, "fresh lock address round-trips from its secret");
    char addr2c[128];
    rc = pqsb_wallet_lock_address_limits(sec2, sec2_len, addr2c, sizeof addr2c, "test", PQSB_LIMITS80_REAL);
    CHECK(rc == 0 && strcmp(addr2, addr2c) == 0, "fresh lock address round-trips under explicit real limits");
    rc = pqsb_wallet_lock_address_limits(sec2, sec2_len, addr2c, sizeof addr2c, "test", PQSB_LIMITS80_LEGACY);
    CHECK(rc == 0 && strcmp(addr2, addr2c) != 0, "fresh lock under legacy limits is a different address");
    /* The fresh lock really is level 80, not all-59: rebuilding its
     * script from its scalars under the REAL limits reproduces its
     * address, and under the LEGACY limits gives a different address. */
    {
        pqsb_lock lk; u256 sc2[79], k2;
        for (int j = 0; j < 79; j++) u256_from_bytes_be(sec2 + 32 * j, &sc2[j]);
        u256_from_bytes_be(sec2 + 32 * 79, &k2);
        char a_real[128], a_leg[128];
        int ok_r = pqsb_lock_from_scalars(&lk, sc2, 79, &k2, PQSB_LIMITS80_REAL, 9, 4)
            && pqsb_p2wsh_address("test", lk.script, lk.script_len, a_real, sizeof a_real);
        int ok_l = pqsb_lock_from_scalars(&lk, sc2, 79, &k2, PQSB_LIMITS80_LEGACY, 9, 4)
            && pqsb_p2wsh_address("test", lk.script, lk.script_len, a_leg, sizeof a_leg);
        CHECK(ok_r && ok_l && strcmp(a_real, addr2) == 0 && strcmp(a_leg, addr2) != 0,
              "fresh lock script matches real limits, not legacy limits");
        pqsb_lock_wipe(&lk);
    }

    /* 3. build the job for the vector spend: funding ab*32:0, 50000 in,
     * 48000 out to the dummy P2WPKH, no change, fee exactly 2000,
     * sequence 2147483649. Legacy limits: the vector lock is all-59. */
    uint8_t funding_txid[32]; memset(funding_txid, 0xab, 32);
    uint8_t dest[22]; dest[0] = 0x00; dest[1] = 0x14; memset(dest + 2, 0, 20);
    uint8_t job[16384]; size_t job_len = 0;
    rc = pqsb_wallet_build_job_limits(secret, sizeof secret, funding_txid, 0, 50000,
                               dest, sizeof dest, 48000,
                               NULL, 0, 0, 2147483649, 500000000, 1ULL << 29,
                               job, sizeof job, &job_len, PQSB_LIMITS80_LEGACY);
    CHECK(rc == 0 && job_len == 10350, "job builds (10,350 bytes)");
    CHECK(pqsb_job_validate(job, job_len), "job validates for the solver");

    /* 3b. fee gate: a 5000-litoshi fee template is refused, both at
     * build and at sign time. */
    size_t junk_len = 0;
    rc = pqsb_wallet_build_job_limits(secret, sizeof secret, funding_txid, 0, 50000,
                               dest, sizeof dest, 45000,
                               NULL, 0, 0, 2147483649, 500000000, 1ULL << 29,
                               job, sizeof job, &junk_len, PQSB_LIMITS80_LEGACY);
    CHECK(rc == -1, "build_job refuses a 5000-litoshi fee");
    uint8_t raw0[8192]; size_t raw0_len = 0;
    rc = pqsb_wallet_sign_spend_limits(secret, sizeof secret, funding_txid, 0, 50000,
                                dest, sizeof dest, 45000,
                                NULL, 0, 0, 2147483649, 500000232,
                                raw0, sizeof raw0, &raw0_len, PQSB_LIMITS80_LEGACY);
    CHECK(rc == -1, "sign_spend refuses a 5000-litoshi fee");

    /* 3c. sign at the known-good locktime 500000232 (Python try_tx
     * returns a solution there; model accepts) and check the wtxid
     * against Python's serialization. */
    uint8_t raw[8192]; size_t raw_len = 0;
    rc = pqsb_wallet_sign_spend_limits(secret, sizeof secret, funding_txid, 0, 50000,
                                dest, sizeof dest, 48000,
                                NULL, 0, 0, 2147483649, 500000232,
                                raw, sizeof raw, &raw_len, PQSB_LIMITS80_LEGACY);
    CHECK(rc == 0, "sign_spend succeeds at locktime 500000232 (model-checked)");
    printf("     raw tx length: %zu\n", raw_len);
    uint8_t txid[32]; pqsb_sha256d(raw, raw_len, txid);
    char wtxid[65]; for (int i = 0; i < 32; i++) sprintf(wtxid + 2*i, "%02x", txid[31-i]);
    printf("     spend wtxid: %s\n", wtxid);
    CHECK(strcmp(wtxid, "a07894589332ac335fcd596a72cb78b1da1bce4f4f400182e5ea7ccb739d50a0") == 0,
          "spend wtxid matches Python");

    /* 4. solve in-process, then sign — skipping bad HITs, as the app
     * does: a solver HIT is not a guarantee (try_tx can still fail on
     * pins/arrangements), so a -2 is a reason to resume past that
     * locktime, not to fail the send. */
    char jobpath[] = "/tmp/wallet_test.job";
    FILE *jf = fopen(jobpath, "wb"); fwrite(job, 1, job_len, jf); fclose(jf);
    uint64_t from = 0;
    int signed_ok = 0, skipped = 0;
    uint32_t signed_locktime = 0;
    for (int attempt = 0; attempt < 10 && !signed_ok; attempt++) {
        pqsb_solve_result r;
        rc = pqsb_solve(jobpath, from, 0, 4, "/tmp/wallet_solve_out.txt", "/tmp/wallet_solve_err.txt", &r);
        if (rc != 0 || r.hits != 1) { printf("     solver run failed rc=%d hits=%d\n", rc, r.hits); break; }
        printf("     solve: searched=%llu seconds=%.2f hits=%d locktime=%u\n",
               (unsigned long long)r.searched, r.seconds, r.hits, r.hit_locktime);
        raw_len = 0;
        rc = pqsb_wallet_sign_spend_limits(secret, sizeof secret, funding_txid, 0, 50000,
                                    dest, sizeof dest, 48000,
                                    NULL, 0, 0, 2147483649, r.hit_locktime,
                                    raw, sizeof raw, &raw_len, PQSB_LIMITS80_LEGACY);
        if (rc == 0) { signed_ok = 1; signed_locktime = r.hit_locktime; }
        else if (rc == -2) { skipped++; from = (uint64_t)r.hit_locktime - 500000000 + 1; }
        else break;
    }
    printf("     solver loop: signed at locktime %u after skipping %d bad HIT(s)\n", signed_locktime, skipped);
    CHECK(signed_ok, "solver HIT signs after skipping bad HITs");
    if (signed_ok) {
        uint8_t txid2[32]; pqsb_sha256d(raw, raw_len, txid2);
        char wtxid2[65]; for (int i = 0; i < 32; i++) sprintf(wtxid2 + 2*i, "%02x", txid2[31-i]);
        printf("     solver-signed wtxid: %s\n", wtxid2);
    }

    /* 5. sign with a wrong locktime must fail, not produce a bad tx
     * (500000233 is not a solution: Python try_tx returns None there). */
    rc = pqsb_wallet_sign_spend_limits(secret, sizeof secret, funding_txid, 0, 50000,
                                dest, sizeof dest, 48000,
                                NULL, 0, 0, 2147483649, 500000233,
                                raw, sizeof raw, &raw_len, PQSB_LIMITS80_LEGACY);
    CHECK(rc == -2, "wrong locktime refuses to sign");

    printf(fails ? "RESULT: %d FAILURES\n" : "RESULT: ALL PASS\n", fails);
    free(js);
    return fails ? 1 : 0;
}
