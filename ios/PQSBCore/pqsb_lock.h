/* pqsb_lock.h — the P2WSH PQSB lock with pins, a direct port of
 * qsb2/p2wsh.py, qsb2/p2wsh_pins.py, qsb2/predicate.py, qsb2/tx.py
 * (BIP 143 + addresses), qsb2/solver.py (mode-4 job) and qsb2/model.py
 * (BIP 143 model check) to C.
 *
 * Level 80: 9 positions, 79 commitments, 4 pins, limits [56,59,59,59,
 * 59,59,59,59,59], script 1,985 bytes. The lock's secrets (scalars +
 * ordinary key) live in pqsb_lock and must be wiped after use; the
 * Swift layer stores them only inside the AES-GCM vault blob.
 */
#ifndef PQSB_LOCK_H
#define PQSB_LOCK_H
#include <stdint.h>
#include <stddef.h>
#include "pqsb_u256.h"
#ifdef __cplusplus
extern "C" {
#endif

#define PQSB_MAX_N 128
#define PQSB_MAX_H 10
#define PQSB_MAX_SCRIPT 4096

typedef struct {
    u256 s[PQSB_MAX_N];
    int n, h, k;
    int limits[PQSB_MAX_H];
    u256 key;
    uint8_t pub[33];
    uint8_t script[PQSB_MAX_SCRIPT];
    size_t script_len;
    int codes[PQSB_MAX_H + 1]; /* codes[0]=0, then offsets after each separator */
    uint8_t coms[PQSB_MAX_N][20];
    uint8_t openings[PQSB_MAX_N][80];
    size_t opening_len[PQSB_MAX_N];
    uint8_t tags[PQSB_MAX_N][32];
    /* sorted signed scalars for matches(): value, entry, sign */
    u256 skeys[2 * PQSB_MAX_N];
    int skey_j[2 * PQSB_MAX_N];
    int skey_e[2 * PQSB_MAX_N];
    int skey_n;
} pqsb_lock;

typedef struct {
    uint8_t txid[32]; /* display order (as hex) */
    uint32_t vout;
    uint32_t sequence;
} pqsb_input;

typedef struct {
    int64_t value;
    uint8_t script[128];
    size_t script_len;
} pqsb_output;

typedef struct {
    int32_t version;
    uint32_t locktime;
    pqsb_input inputs[4];
    int n_inputs;
    pqsb_output outputs[4];
    int n_outputs;
} pqsb_tx;

/* Random bytes: SecRandomCopyBytes on Apple platforms, /dev/urandom elsewhere. */
int pqsb_random_bytes(uint8_t *out, size_t len);
/* Deterministic lock from given scalars/key (test vectors / restore). */
int pqsb_lock_from_scalars(pqsb_lock *lock, const u256 *scalars, int n,
                           const u256 *key, const int *limits, int h, int pins);
int pqsb_lock_generate(pqsb_lock *lock, const int *limits, int h, int n, int pins);
/* Recompute the script and check it matches a stored script (from_json check). */
int pqsb_lock_check_script(const pqsb_lock *lock, const uint8_t *script, size_t len);

/* Script helpers */
size_t pqsb_push(const uint8_t *data, size_t len, uint8_t *out);
size_t pqsb_push_num(int v, uint8_t *out);
int pqsb_separators_after(const uint8_t *script, size_t len, int *codes, int max_codes);

/* BIP 143 */
void pqsb_bip143_digest(const pqsb_tx *tx, int index, const uint8_t *script_code,
                        size_t code_len, int64_t amount, u256 *digest_out);
void pqsb_tx_serialize(const pqsb_tx *tx, const uint8_t **witness, const size_t *wit_lens,
                       int wit_count, int with_witness, uint8_t *out, size_t *out_len);
/* Full serialization with a witness (items = witness stack, script last).
 * out_cap is the size of `out`; returns 0 (instead of overflowing the
 * buffer) when the serialized spend does not fit. */
size_t pqsb_tx_serialize_wit(const pqsb_tx *tx, const uint8_t **items, const size_t *item_lens,
                             int n_items, uint8_t *out, size_t out_cap);
void pqsb_tx_txid(const pqsb_tx *tx, uint8_t out[32]);

/* Addresses (Litecoin) */
int pqsb_p2wsh_address(const char *network, const uint8_t *script, size_t script_len,
                       char *out, size_t out_size);
int pqsb_script_of_address(const char *addr, const char *network,
                           uint8_t *out, size_t *out_len);

/* Predicate / search */
int pqsb_sign_of(const u256 *z0, const u256 *z1, const u256 *s, int D);
int pqsb_items(const u256 *z0, const u256 *z1, const u256 *s, int e,
               uint8_t *t_out, size_t *t_len, uint8_t *a_out, uint8_t *b_out);
/* try_tx: returns 1 and fills sol[j][e] per position, or 0. */
int pqsb_try_tx(const pqsb_lock *lock, const pqsb_tx *tx, int64_t amount,
                int sol_j[PQSB_MAX_H], int sol_e[PQSB_MAX_H]);
int pqsb_items_ok(const pqsb_lock *lock, const pqsb_tx *tx, int64_t amount,
                  const int *sol_j, const int *sol_e);
/* Witness: items are returned as length-prefixed blobs in `out` (each item
 * preceded by its varint length is NOT used; items are returned as an array
 * of (ptr,len) into a caller buffer). Returns item count or -1. */
int pqsb_witness(const pqsb_lock *lock, const pqsb_tx *tx, int64_t amount,
                 const int *sol_j, const int *sol_e,
                 uint8_t *buf, size_t buf_len, size_t *item_lens, int max_items);
/* Mode-4 solver job, byte-identical to qsb2/solver.py job(). */
size_t pqsb_job(const pqsb_lock *lock, const pqsb_tx *tx, int64_t amount,
                uint32_t start, uint64_t count, uint8_t *out, size_t out_size);
/* Model check of a spend (BIP 143, legacy=False). Returns 1 if accepted. */
int pqsb_model_run(const uint8_t *script, size_t script_len,
                   const uint8_t **stack, const size_t *stack_lens, int stack_n,
                   const pqsb_tx *tx, int index, int64_t amount, char *why, size_t why_len);
int pqsb_relay_rules(const uint8_t **witness, const size_t *wit_lens, int wit_n,
                     char *why, size_t why_len);
void pqsb_lock_wipe(pqsb_lock *lock);
#ifdef __cplusplus
}
#endif
#endif
