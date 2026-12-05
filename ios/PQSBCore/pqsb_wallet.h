/* pqsb_wallet.h — thin C API over pqsb_lock.h for the Swift app.
 *
 * A vault is one level-80 PQSB lock. Its secret is a 2,560-byte blob:
 * 79 scalars (32 bytes big-endian each, in commitment order) followed by
 * the ordinary key (32 bytes big-endian). The Swift side encrypts this blob
 * with AES-GCM before it ever touches disk; the C code never writes it.
 *
 * A spend is two steps, because the puzzle takes minutes to solve:
 *   1. pqsb_wallet_build_job() — build the job bytes for a fixed spend
 *      template (funding UTXO, destination, change, sequence). The Swift
 *      side runs the solver on the job in chunks until it reports a HIT
 *      locktime.
 *   2. pqsb_wallet_sign_spend() — rebuild the same template with that
 *      locktime, find the solution with try_tx, build the witness, check it
 *      against the C model, and serialize the raw transaction.
 * The two steps must use identical parameters; if they differ, try_tx finds
 * nothing and sign returns an error rather than a bad transaction.
 */
#ifndef PQSB_WALLET_H
#define PQSB_WALLET_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PQSB_WALLET_SECRET_LEN 2560 /* 79 scalars + 1 key, 32 bytes each */
#define PQSB_WALLET_FEE 2000        /* litoshis per spend, as in the proven runs */

/* Generate a fresh level-80 lock. Fills `address` (a bech32 P2WSH address
 * for `network`: "main", "test" or "regtest") and `secret` (2,560 bytes).
 * Returns 0 on success, -1 on failure. */
int pqsb_wallet_new_lock(char *address, size_t addr_size,
                         uint8_t *secret, size_t *secret_len,
                         const char *network);

/* Rebuild a lock's P2WSH address from its secret blob (display/verify). */
int pqsb_wallet_lock_address(const uint8_t *secret, size_t secret_len,
                             char *address, size_t addr_size,
                             const char *network);

/* Build the solver job for a spend template. `funding_txid` is in display
 * order (as explorers show it). `change_amount` is 0 for no change output.
 * `start`/`count` are the job's locktime search range (start 500000000,
 * count 1<<29, as in the proven runs). Fills `job` and `job_len`. */
int pqsb_wallet_build_job(const uint8_t *secret, size_t secret_len,
                          const uint8_t *funding_txid, uint32_t funding_vout,
                          int64_t funding_amount,
                          const uint8_t *dest_script, size_t dest_len, int64_t dest_amount,
                          const uint8_t *change_script, size_t change_len, int64_t change_amount,
                          uint32_t sequence, uint32_t start, uint64_t count,
                          uint8_t *job, size_t job_size, size_t *job_len);

/* Sign a spend once the solver reported `locktime`. Returns 0 and fills
 * `raw_tx` with the serialized transaction (with witness). Returns -1 on
 * bad arguments, -2 if no solution exists at this locktime (the job and
 * the sign call disagreed), -3 if the built witness fails the C model. */
int pqsb_wallet_sign_spend(const uint8_t *secret, size_t secret_len,
                           const uint8_t *funding_txid, uint32_t funding_vout,
                           int64_t funding_amount,
                           const uint8_t *dest_script, size_t dest_len, int64_t dest_amount,
                           const uint8_t *change_script, size_t change_len, int64_t change_amount,
                           uint32_t sequence, uint32_t locktime,
                           uint8_t *raw_tx, size_t raw_size, size_t *raw_len);

#ifdef __cplusplus
}
#endif

#endif /* PQSB_WALLET_H */
