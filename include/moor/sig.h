/*
 * MOOR -- Post-quantum signature wrapper (ML-DSA-65 / CRYSTALS-Dilithium3)
 */
#ifndef MOOR_SIG_H
#define MOOR_SIG_H

#include <stdint.h>
#include <stddef.h>

#define MOOR_MLDSA_PK_LEN   1952   /* ML-DSA-65 public key */
#define MOOR_MLDSA_SK_LEN   4032   /* ML-DSA-65 secret key */
#define MOOR_MLDSA_SIG_LEN  3309   /* ML-DSA-65 signature (FIPS 204) */

/* Generate an ML-DSA-65 keypair. Returns 0 on success. */
int moor_mldsa_keygen(uint8_t *pk, uint8_t *sk);

/* Sign a message with ML-DSA-65. Returns 0 on success.
 * sig must have room for MOOR_MLDSA_SIG_LEN bytes.
 * *sig_len is set to the actual signature length. */
int moor_mldsa_sign(uint8_t *sig, size_t *sig_len,
                    const uint8_t *msg, size_t msg_len,
                    const uint8_t *sk);

/* Verify an ML-DSA-65 signature. Returns 0 if valid, -1 otherwise. */
int moor_mldsa_verify(const uint8_t *sig, size_t sig_len,
                      const uint8_t *msg, size_t msg_len,
                      const uint8_t *pk);

/* ------------------------------------------------------------------ *
 *  Crypto-agility: SLH-DSA (hash-based) + trust-root hybrid signature *
 * ------------------------------------------------------------------ */

/* SLH-DSA / SPHINCS+-SHA2-192s-simple (NIST FIPS 205, hash-based).
 * Tiny keys, large (16 KB) signatures, slow signing -- ideal for the
 * long-lived, infrequently-signed trust roots (DA consensus, HS identity).
 * Being hash-based, it rests on NO lattice assumption, so it survives any
 * advance against the structured-lattice schemes (ML-KEM/ML-DSA/Falcon). */
#define MOOR_SLHDSA_PK_LEN   48
#define MOOR_SLHDSA_SK_LEN   96
#define MOOR_SLHDSA_SIG_LEN  16224

int moor_slhdsa_keygen(uint8_t *pk, uint8_t *sk);
int moor_slhdsa_sign(uint8_t *sig, size_t *sig_len,
                     const uint8_t *msg, size_t msg_len, const uint8_t *sk);
int moor_slhdsa_verify(const uint8_t *sig, size_t sig_len,
                       const uint8_t *msg, size_t msg_len, const uint8_t *pk);

/* ---- Trust-root hybrid signature: ML-DSA-65 + SLH-DSA-192s ----
 * Both are produced over the same message and BOTH must verify. A forgery
 * needs the lattice scheme AND the hash-based scheme broken. Key and
 * signature are the ML-DSA part concatenated with the SLH-DSA part (both
 * schemes emit fixed-length signatures), in that order. */
#define MOOR_HYBRID_SIG_PK_LEN  (MOOR_MLDSA_PK_LEN + MOOR_SLHDSA_PK_LEN)   /* 1952 + 48 */
#define MOOR_HYBRID_SIG_SK_LEN  (MOOR_MLDSA_SK_LEN + MOOR_SLHDSA_SK_LEN)   /* 4032 + 96 */
#define MOOR_HYBRID_SIG_LEN     (MOOR_MLDSA_SIG_LEN + MOOR_SLHDSA_SIG_LEN) /* 3309 + 16224 */

int moor_sig_hybrid_keygen(uint8_t *pk, uint8_t *sk);
int moor_sig_hybrid_sign(uint8_t *sig, size_t *sig_len,
                         const uint8_t *msg, size_t msg_len, const uint8_t *sk);
int moor_sig_hybrid_verify(const uint8_t *sig, size_t sig_len,
                           const uint8_t *msg, size_t msg_len, const uint8_t *pk);

#endif /* MOOR_SIG_H */
