/* Host test for the Dec 6 sign-path hardening in pqsb_lock.c.
 *
 * The Dec 6 sign crash was never reproduced on host, so the sign
 * path was hardened at every site UBSan / manual review flagged as
 * undefined or out-of-bounds, and this test pins each one: a model
 * run that used to invoke UB must now fail (or accept) cleanly and
 * never crash, under ASan/UBSan.
 *
 * Cases:
 *  1. PICK whose index item is 32 bytes (decode_num len > 8).
 *  2. ADD whose operands are 32 bytes.
 *  3. ADD that overflows int64 (INT64_MAX + 1).
 *  4. ADD that produces INT64_MIN (push_num_bytes 9-byte case).
 *  5. Truncated PUSHDATA1/2/4 scripts (script_parse_next OOB read).
 *  6. A script that leaves a 32-byte item as the final top value.
 *  7. bech32 round trip (the uint32_t accumulator fix).
 *
 * Build: gcc -O1 -g -fsanitize=address,undefined -I.. test_model_hardening.c \
 *        ../pqsb_hash.c ../pqsb_u256.c ../pqsb_lock.c ../pqsb_wallet.c -o test_model_hardening
 * Run:   ASAN_OPTIONS=detect_leaks=0 ./test_model_hardening
 * Broadcasts nothing. Touches no network.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "../pqsb_lock.h"
#include "../pqsb_hash.h"
#include "../pqsb_wallet.h"

static int fails = 0;
#define CHECK(cond, msg) do { if (cond) printf("ok   %s\n", msg); else { printf("FAIL %s\n", msg); fails++; } } while (0)

/* Run the model on a script with an empty starting stack. The tx is
 * never read by scripts without CHECKSIG; pass a zeroed one. */
static int run(const uint8_t *script, size_t len, char *why, size_t why_len) {
    pqsb_tx tx; memset(&tx, 0, sizeof tx);
    return pqsb_model_run(script, len, NULL, NULL, 0, &tx, 0, 0, why, why_len);
}

static void push_bytes(uint8_t *buf, size_t *at, const uint8_t *data, size_t n) {
    buf[(*at)++] = (uint8_t)n;
    memcpy(buf + *at, data, n); *at += n;
}

int main(void) {
    char why[256];

    /* 1. PICK with a 32-byte index: decode_num must fail, not shift
     * a 64-bit value by up to 8*32 (UB). */
    {
        uint8_t s[64]; size_t at = 0;
        uint8_t v32[32]; memset(v32, 0x11, sizeof v32);
        push_bytes(s, &at, v32, 32);
        s[at++] = 0x79; /* PICK */
        int r = run(s, at, why, sizeof why);
        CHECK(r == 0 && strstr(why, "not a number") != NULL, "PICK with 32-byte index fails cleanly");
    }
    /* 2. ADD with 32-byte operands. */
    {
        uint8_t s[80]; size_t at = 0;
        uint8_t v32[32]; memset(v32, 0x22, sizeof v32);
        push_bytes(s, &at, v32, 32);
        push_bytes(s, &at, v32, 32);
        s[at++] = 0x93; /* ADD */
        int r = run(s, at, why, sizeof why);
        CHECK(r == 0 && strstr(why, "not a number") != NULL, "ADD with 32-byte operands fails cleanly");
    }
    /* 3. ADD overflow: INT64_MAX + 1. */
    {
        uint8_t s[32]; size_t at = 0;
        uint8_t mx[8] = {0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x7f};
        push_bytes(s, &at, mx, 8);
        s[at++] = 0x51; /* OP_1 */
        s[at++] = 0x93; /* ADD */
        int r = run(s, at, why, sizeof why);
        CHECK(r == 0 && strstr(why, "overflow") != NULL, "ADD INT64_MAX+1 fails cleanly (no signed overflow)");
    }
    /* 4. ADD producing INT64_MIN: -2^62 + -2^62. push_num_bytes
     * must encode it in 9 bytes without writing past its buffer,
     * and the model must accept (nonzero top, one item left). */
    {
        uint8_t s[32]; size_t at = 0;
        uint8_t neg[8] = {0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xc0}; /* -2^62 */
        push_bytes(s, &at, neg, 8);
        push_bytes(s, &at, neg, 8);
        s[at++] = 0x93; /* ADD */
        int r = run(s, at, why, sizeof why);
        CHECK(r == 1 && strcmp(why, "accepted") == 0, "ADD -2^62 + -2^62 = INT64_MIN accepted (9-byte push_num)");
    }
    /* 5. Truncated PUSHDATA opcodes: the length bytes sit past the
     * end of the script, so script_parse_next must return -1 without
     * reading them. The scripts are heap-allocated at their exact
     * size, so any over-read is an ASan heap-buffer-overflow. */
    {
        uint8_t *s = (uint8_t *)malloc(1); s[0] = 0x4c; /* PUSHDATA1, no length byte */
        int r = run(s, 1, why, sizeof why);
        CHECK(r == 0 && strstr(why, "bad push") != NULL, "truncated PUSHDATA1 fails without over-read");
        free(s);
    }
    {
        uint8_t *s = (uint8_t *)malloc(2); s[0] = 0x4d; s[1] = 0x01; /* PUSHDATA2, one length byte */
        int r = run(s, 2, why, sizeof why);
        CHECK(r == 0 && strstr(why, "bad push") != NULL, "truncated PUSHDATA2 fails without over-read");
        free(s);
    }
    {
        uint8_t *s = (uint8_t *)malloc(4); s[0] = 0x4e; s[1] = 0x01; s[2] = 0x02; s[3] = 0x03;
        int r = run(s, 4, why, sizeof why);
        CHECK(r == 0 && strstr(why, "bad push") != NULL, "truncated PUSHDATA4 fails without over-read");
        free(s);
    }
    /* 6. Final top value is a 32-byte item: the end-of-run decode
     * must fail cleanly. */
    {
        uint8_t s[64]; size_t at = 0;
        uint8_t v32[32]; memset(v32, 0x33, sizeof v32);
        push_bytes(s, &at, v32, 32);
        int r = run(s, at, why, sizeof why);
        CHECK(r == 0 && strstr(why, "not a number") != NULL, "32-byte final top value fails cleanly");
    }
    /* 7. bech32 round trip: the address encoder's accumulator is
     * uint32_t now (it legitimately accumulates the last 32 bits of
     * the stream, which was signed-int UB before). */
    {
        pqsb_lock lock;
        if (!pqsb_lock_generate(&lock, PQSB_LIMITS80_REAL, 9, 79, 4)) {
            printf("FAIL lock did not generate\n"); fails++;
        } else {
            char addr[128];
            int rc = pqsb_p2wsh_address("main", lock.script, lock.script_len, addr, sizeof addr);
            CHECK(rc == 1, "bech32 address encodes");
            uint8_t prog[64]; size_t plen = 0;
            int rc2 = pqsb_script_of_address(addr, "main", prog, &plen);
            uint8_t h[32]; pqsb_sha256(lock.script, lock.script_len, h);
            CHECK(rc2 == 1 && plen == 34 && prog[0] == 0x00 && prog[1] == 0x20 &&
                  memcmp(prog + 2, h, 32) == 0, "bech32 address decodes to the script hash");
            pqsb_lock_wipe(&lock);
        }
    }

    if (fails == 0) printf("RESULT: ALL PASS\n");
    else printf("RESULT: %d FAILURES\n", fails);
    return fails ? 1 : 0;
}
