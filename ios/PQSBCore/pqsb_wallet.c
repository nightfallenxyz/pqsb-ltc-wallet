/* pqsb_wallet.c — thin C API over pqsb_lock.h for the Swift app.
 *
 * Limits are per-vault (see pqsb_wallet.h): new vaults use the real
 * level-80 limits {56,59x8}; vaults made before the 2026-12-06 fix are
 * all-59 legacy locks and must be opened with the legacy limits, or
 * their addresses will not match and their funds will look lost.
 * Every spend built or signed here costs exactly PQSB_WALLET_FEE
 * (2,000 litoshis); any other fee is refused. */
#include "pqsb_wallet.h"
#include "pqsb_lock.h"
#include <string.h>

const int PQSB_LIMITS80_REAL[9] = {56, 59, 59, 59, 59, 59, 59, 59, 59};
const int PQSB_LIMITS80_LEGACY[9] = {59, 59, 59, 59, 59, 59, 59, 59, 59};

static int limits_ok(const int *limits) {
    if (!limits) return 0;
    for (int i = 0; i < 9; i++)
        if (limits[i] < 1 || limits[i] > 64) return 0;
    return 1;
}

/* Fee gate: funding - dest - change must be exactly 2,000 litoshis. */
static int fee_ok(int64_t funding, int64_t dest, int64_t change) {
    return dest > 0 && change >= 0 && funding - dest - change == PQSB_WALLET_FEE;
}

static int lock_from_secret_limits(const uint8_t *secret, size_t secret_len,
                                   const int *limits, pqsb_lock *lock) {
    if (!secret || secret_len != PQSB_WALLET_SECRET_LEN || !lock) return 0;
    if (!limits_ok(limits)) return 0;
    u256 scalars[PQSB_MAX_N], key;
    for (int j = 0; j < 79; j++) u256_from_bytes_be(secret + 32 * j, &scalars[j]);
    u256_from_bytes_be(secret + 32 * 79, &key);
    return pqsb_lock_from_scalars(lock, scalars, 79, &key, limits, 9, 4);
}

int pqsb_wallet_new_lock_limits(char *address, size_t addr_size,
                                uint8_t *secret, size_t *secret_len,
                                const char *network, const int *limits) {
    if (!address || !secret || !secret_len) return -1;
    if (!limits_ok(limits)) return -1;
    pqsb_lock lock;
    for (int attempt = 0; attempt < 10; attempt++) {
        if (!pqsb_lock_generate(&lock, limits, 9, 79, 4)) continue;
        if (!pqsb_p2wsh_address(network, lock.script, lock.script_len, address, addr_size)) {
            pqsb_lock_wipe(&lock);
            return -1;
        }
        for (int j = 0; j < 79; j++) u256_to_bytes_be(&lock.s[j], secret + 32 * j);
        u256_to_bytes_be(&lock.key, secret + 32 * 79);
        *secret_len = PQSB_WALLET_SECRET_LEN;
        pqsb_lock_wipe(&lock);
        return 0;
    }
    return -1;
}

int pqsb_wallet_new_lock(char *address, size_t addr_size,
                         uint8_t *secret, size_t *secret_len,
                         const char *network) {
    return pqsb_wallet_new_lock_limits(address, addr_size, secret, secret_len,
                                       network, PQSB_LIMITS80_REAL);
}

int pqsb_wallet_lock_address_limits(const uint8_t *secret, size_t secret_len,
                                    char *address, size_t addr_size,
                                    const char *network, const int *limits) {
    pqsb_lock lock;
    if (!lock_from_secret_limits(secret, secret_len, limits, &lock)) return -1;
    int ok = pqsb_p2wsh_address(network, lock.script, lock.script_len, address, addr_size);
    pqsb_lock_wipe(&lock);
    return ok ? 0 : -1;
}

int pqsb_wallet_lock_address(const uint8_t *secret, size_t secret_len,
                             char *address, size_t addr_size,
                             const char *network) {
    return pqsb_wallet_lock_address_limits(secret, secret_len, address, addr_size,
                                           network, PQSB_LIMITS80_REAL);
}

static void build_tx(pqsb_tx *tx, const uint8_t *funding_txid, uint32_t funding_vout,
                     const uint8_t *dest_script, size_t dest_len, int64_t dest_amount,
                     const uint8_t *change_script, size_t change_len, int64_t change_amount,
                     uint32_t sequence, uint32_t locktime) {
    memset(tx, 0, sizeof *tx);
    tx->version = 2;
    tx->locktime = locktime;
    tx->n_inputs = 1;
    memcpy(tx->inputs[0].txid, funding_txid, 32);
    tx->inputs[0].vout = funding_vout;
    tx->inputs[0].sequence = sequence;
    tx->n_outputs = change_amount > 0 ? 2 : 1;
    tx->outputs[0].value = dest_amount;
    memcpy(tx->outputs[0].script, dest_script, dest_len);
    tx->outputs[0].script_len = dest_len;
    if (change_amount > 0) {
        tx->outputs[1].value = change_amount;
        memcpy(tx->outputs[1].script, change_script, change_len);
        tx->outputs[1].script_len = change_len;
    }
}

int pqsb_wallet_build_job_limits(const uint8_t *secret, size_t secret_len,
                          const uint8_t *funding_txid, uint32_t funding_vout,
                          int64_t funding_amount,
                          const uint8_t *dest_script, size_t dest_len, int64_t dest_amount,
                          const uint8_t *change_script, size_t change_len, int64_t change_amount,
                          uint32_t sequence, uint32_t start, uint64_t count,
                          uint8_t *job, size_t job_size, size_t *job_len,
                          const int *limits) {
    if (!funding_txid || !dest_script || !job || !job_len) return -1;
    if (dest_len > 34 || (change_amount > 0 && (!change_script || change_len > 34))) return -1;
    if (!fee_ok(funding_amount, dest_amount, change_amount)) return -1;
    pqsb_lock lock;
    if (!lock_from_secret_limits(secret, secret_len, limits, &lock)) return -1;
    pqsb_tx tx;
    build_tx(&tx, funding_txid, funding_vout, dest_script, dest_len, dest_amount,
             change_script, change_len, change_amount, sequence, 0);
    size_t n = pqsb_job(&lock, &tx, funding_amount, start, count, job, job_size);
    pqsb_lock_wipe(&lock);
    if (n == 0 || n > job_size) return -1;
    *job_len = n;
    return 0;
}

int pqsb_wallet_build_job(const uint8_t *secret, size_t secret_len,
                          const uint8_t *funding_txid, uint32_t funding_vout,
                          int64_t funding_amount,
                          const uint8_t *dest_script, size_t dest_len, int64_t dest_amount,
                          const uint8_t *change_script, size_t change_len, int64_t change_amount,
                          uint32_t sequence, uint32_t start, uint64_t count,
                          uint8_t *job, size_t job_size, size_t *job_len) {
    return pqsb_wallet_build_job_limits(secret, secret_len, funding_txid, funding_vout,
                                        funding_amount, dest_script, dest_len, dest_amount,
                                        change_script, change_len, change_amount,
                                        sequence, start, count, job, job_size, job_len,
                                        PQSB_LIMITS80_REAL);
}

int pqsb_wallet_sign_spend_limits(const uint8_t *secret, size_t secret_len,
                           const uint8_t *funding_txid, uint32_t funding_vout,
                           int64_t funding_amount,
                           const uint8_t *dest_script, size_t dest_len, int64_t dest_amount,
                           const uint8_t *change_script, size_t change_len, int64_t change_amount,
                           uint32_t sequence, uint32_t locktime,
                           uint8_t *raw_tx, size_t raw_size, size_t *raw_len,
                           const int *limits) {
    if (!funding_txid || !dest_script || !raw_tx || !raw_len) return -1;
    if (dest_len > 34 || (change_amount > 0 && (!change_script || change_len > 34))) return -1;
    if (!fee_ok(funding_amount, dest_amount, change_amount)) return -1;
    pqsb_lock lock;
    if (!lock_from_secret_limits(secret, secret_len, limits, &lock)) return -1;
    pqsb_tx tx;
    build_tx(&tx, funding_txid, funding_vout, dest_script, dest_len, dest_amount,
             change_script, change_len, change_amount, sequence, locktime);
    int sol_j[PQSB_MAX_H], sol_e[PQSB_MAX_H];
    int rc = -2;
    if (pqsb_try_tx(&lock, &tx, funding_amount, sol_j, sol_e)) {
        uint8_t wbuf[8192]; size_t wlens[64];
        int n_items = pqsb_witness(&lock, &tx, funding_amount, sol_j, sol_e,
                                   wbuf, sizeof wbuf, wlens, 64);
        if (n_items > 0) {
            const uint8_t *items[64]; size_t off = 0;
            for (int i = 0; i < n_items; i++) { items[i] = wbuf + off; off += wlens[i]; }
            char why[256];
            if (pqsb_model_run(items[n_items - 1], wlens[n_items - 1], items, wlens,
                               n_items - 1, &tx, 0, funding_amount, why, sizeof why)) {
                size_t n = pqsb_tx_serialize_wit(&tx, items, wlens, n_items, raw_tx, raw_size);
                if (n > 0 && n <= raw_size) { *raw_len = n; rc = 0; }
                else rc = -3; /* serialized spend did not fit the buffer: fail, do not overflow */
            } else rc = -3;
        }
    }
    pqsb_lock_wipe(&lock);
    return rc;
}

int pqsb_wallet_sign_spend(const uint8_t *secret, size_t secret_len,
                           const uint8_t *funding_txid, uint32_t funding_vout,
                           int64_t funding_amount,
                           const uint8_t *dest_script, size_t dest_len, int64_t dest_amount,
                           const uint8_t *change_script, size_t change_len, int64_t change_amount,
                           uint32_t sequence, uint32_t locktime,
                           uint8_t *raw_tx, size_t raw_size, size_t *raw_len) {
    return pqsb_wallet_sign_spend_limits(secret, secret_len, funding_txid, funding_vout,
                                         funding_amount, dest_script, dest_len, dest_amount,
                                         change_script, change_len, change_amount,
                                         sequence, locktime, raw_tx, raw_size, raw_len,
                                         PQSB_LIMITS80_REAL);
}
