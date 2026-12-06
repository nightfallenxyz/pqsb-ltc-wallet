/* pqsb_wallet.h — thin C API over pqsb_lock.h for the Swift app.
 *
 * A vault is one level-80 PQSB lock. Its secret is a 2,560-byte blob:
 * 79 scalars (32 bytes big-endian each, in commitment order) followed by
 * the ordinary key (32 bytes big-endian). The Swift side encrypts this blob
 * with AES-GCM before it ever touches disk; the C code never writes it.
 *
 * LIMITS — READ THIS. The secret blob carries NO limits, so the limits
 * are a per-vault property stored by the caller (the Swift Vault record):
 *   - PQSB_LIMITS80_REAL    = {56,59,59,59,59,59,59,59,59}: the real
 *     level-80 limits (qsb2/p2wsh_pins.py LEVELS[80]). Forgery bound
 *     ~2^-80 per try (classical), owner tries ~3.7B. ALL new vaults use
 *     these. The plain functions below (pqsb_wallet_new_lock,
 *     pqsb_wallet_lock_address, pqsb_wallet_build_job,
 *     pqsb_wallet_sign_spend) use the real limits.
 *   - PQSB_LIMITS80_LEGACY  = {59,59,59,59,59,59,59,59,59}: the TEST
 *     limits (PinLock.level(80, test=True)). Every iOS vault created
 *     before the 2026-12-06 fix used these by mistake, so their forgery
 *     bound is ~2^-56 and their owner tries are ~221. Those vaults are
 *     still spendable — but ONLY with the legacy limits, because the
 *     limits change the script and therefore the address: the same
 *     secret under the real limits is a different vault. Callers MUST
 *     use the *_limits() variants with the vault's stored limits for
 *     any vault made before the fix (stored as limits==nil in Swift,
 *     which means legacy). Never re-derive an old vault's address with
 *     the real limits, or its funds will look lost.
 * The host test vector (pqsb_vector.json) is a TEST-limits lock, so
 * test_wallet.c uses the *_limits() variants with PQSB_LIMITS80_LEGACY.
 *
 * FEE: every spend built or signed here costs exactly 2,000 litoshis
 * (funding - dest - change == PQSB_WALLET_FEE), the fee of the proven
 * runs. A template with any other fee is refused (-1). The Swift and
 * Python layers enforce the same fee before they get here; this is the
 * last gate, in the core, so no caller can build an over- or
 * under-paying spend by mistake.
 *
 * A spend is two steps, because the puzzle takes minutes to solve:
 *   1. pqsb_wallet_build_job() — build the job bytes for a fixed spend
 *      template (funding UTXO, destination, change, sequence). The Swift
 *      side runs the solver on the job in chunks until it reports a HIT
 *      locktime. One job covers ONE sequence number over 2^29 locktimes;
 *      real level 80 needs ~3.7B tries on average, so the app must try
 *      further sequence numbers when one range is exhausted (see
 *      SolveEngine — the Python port's solver.search() does the same).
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

/* Real level-80 limits (see header comment). New vaults only. */
extern const int PQSB_LIMITS80_REAL[9];
/* Test limits, used by every iOS vault made before the 2026-12-06 fix. */
extern const int PQSB_LIMITS80_LEGACY[9];

/* Generate a fresh level-80 lock (real limits). Fills `address` (a bech32
 * P2WSH address for `network`: "main", "test" or "regtest") and `secret`
 * (2,560 bytes). Returns 0 on success, -1 on failure. */
int pqsb_wallet_new_lock(char *address, size_t addr_size,
                         uint8_t *secret, size_t *secret_len,
                         const char *network);

/* Rebuild a lock's P2WSH address from its secret blob (display/verify).
 * Uses the real limits. For a legacy (all-59) vault use
 * pqsb_wallet_lock_address_limits with PQSB_LIMITS80_LEGACY. */
int pqsb_wallet_lock_address(const uint8_t *secret, size_t secret_len,
                             char *address, size_t addr_size,
                             const char *network);

/* Build the solver job for a spend template. `funding_txid` is in display
 * order (as explorers show it). `change_amount` is 0 for no change output.
 * `start`/`count` are the job's locktime search range (start 500000000,
 * count 1<<29, as in the proven runs). The fee (funding - dest - change)
 * must be exactly PQSB_WALLET_FEE. Fills `job` and `job_len`. Uses the
 * real limits; for a legacy vault use pqsb_wallet_build_job_limits. */
int pqsb_wallet_build_job(const uint8_t *secret, size_t secret_len,
                          const uint8_t *funding_txid, uint32_t funding_vout,
                          int64_t funding_amount,
                          const uint8_t *dest_script, size_t dest_len, int64_t dest_amount,
                          const uint8_t *change_script, size_t change_len, int64_t change_amount,
                          uint32_t sequence, uint32_t start, uint64_t count,
                          uint8_t *job, size_t job_size, size_t *job_len);

/* Sign a spend once the solver reported `locktime`. Returns 0 and fills
 * `raw_tx` with the serialized transaction (with witness). Returns -1 on
 * bad arguments (including a fee other than PQSB_WALLET_FEE), -2 if no
 * solution exists at this locktime (the job and the sign call disagreed),
 * -3 if the built witness fails the C model. Uses the real limits; for a
 * legacy vault use pqsb_wallet_sign_spend_limits. */
int pqsb_wallet_sign_spend(const uint8_t *secret, size_t secret_len,
                           const uint8_t *funding_txid, uint32_t funding_vout,
                           int64_t funding_amount,
                           const uint8_t *dest_script, size_t dest_len, int64_t dest_amount,
                           const uint8_t *change_script, size_t change_len, int64_t change_amount,
                           uint32_t sequence, uint32_t locktime,
                           uint8_t *raw_tx, size_t raw_size, size_t *raw_len);

/* Per-vault-limits variants of the three functions above. `limits` is 9
 * ints, each 1..64 (the real limits, the legacy limits, or a test lock's
 * limits). These are the functions to call for any vault whose limits are
 * stored with it — which is every vault. */
int pqsb_wallet_new_lock_limits(char *address, size_t addr_size,
                                uint8_t *secret, size_t *secret_len,
                                const char *network, const int *limits);
int pqsb_wallet_lock_address_limits(const uint8_t *secret, size_t secret_len,
                                    char *address, size_t addr_size,
                                    const char *network, const int *limits);
int pqsb_wallet_build_job_limits(const uint8_t *secret, size_t secret_len,
                                 const uint8_t *funding_txid, uint32_t funding_vout,
                                 int64_t funding_amount,
                                 const uint8_t *dest_script, size_t dest_len, int64_t dest_amount,
                                 const uint8_t *change_script, size_t change_len, int64_t change_amount,
                                 uint32_t sequence, uint32_t start, uint64_t count,
                                 uint8_t *job, size_t job_size, size_t *job_len,
                                 const int *limits);
int pqsb_wallet_sign_spend_limits(const uint8_t *secret, size_t secret_len,
                                  const uint8_t *funding_txid, uint32_t funding_vout,
                                  int64_t funding_amount,
                                  const uint8_t *dest_script, size_t dest_len, int64_t dest_amount,
                                  const uint8_t *change_script, size_t change_len, int64_t change_amount,
                                  uint32_t sequence, uint32_t locktime,
                                  uint8_t *raw_tx, size_t raw_size, size_t *raw_len,
                                  const int *limits);

#ifdef __cplusplus
}
#endif

#endif /* PQSB_WALLET_H */
