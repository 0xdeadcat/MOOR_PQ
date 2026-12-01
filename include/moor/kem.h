/*
 * MOOR -- Post-quantum KEM wrapper (CRYSTALS-Kyber768)
 */
#ifndef MOOR_KEM_H
#define MOOR_KEM_H

#include <stdint.h>
#include <stddef.h>

#define MOOR_KEM_PK_LEN   1184   /* Kyber768 public key */
#define MOOR_KEM_SK_LEN   2400   /* Kyber768 secret key */
#define MOOR_KEM_CT_LEN   1088   /* Kyber768 ciphertext */
#define MOOR_KEM_SS_LEN   32     /* Shared secret */

/* Generate a Kyber768 keypair. Returns 0 on success. */
int moor_kem_keygen(uint8_t *pk, uint8_t *sk);

/* Encapsulate: produce ciphertext + shared secret from recipient's pk.
 * Returns 0 on success. */
int moor_kem_encapsulate(uint8_t *ct, uint8_t *ss, const uint8_t *pk);

/* Decapsulate: recover shared secret from ciphertext using own sk.
 * Returns 0 on success. */
int moor_kem_decapsulate(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);

/* ------------------------------------------------------------------ *
 *  Crypto-agility: algorithm-dispatched KEM + trust-root hybrid       *
 * ------------------------------------------------------------------ */

#include "moor/crypto_suite.h"   /* moor_kem_alg_t */

/* HQC-192 (code-based, NIST round-4 selection) component sizes. */
#define MOOR_HQC192_PK_LEN   4522
#define MOOR_HQC192_SK_LEN   4586
#define MOOR_HQC192_CT_LEN   8978
#define MOOR_HQC192_SS_LEN   64     /* HQC native secret (combiner reduces to 32) */

/* Largest component buffers, for callers that size a single buffer. */
#define MOOR_KEM_MAX_PK_LEN  MOOR_HQC192_PK_LEN
#define MOOR_KEM_MAX_CT_LEN  MOOR_HQC192_CT_LEN
#define MOOR_KEM_MAX_SK_LEN  MOOR_HQC192_SK_LEN

/* Algorithm-dispatched KEM. `alg` selects ML-KEM-768 or HQC-192; buffers must
 * be sized for that algorithm (see moor_kem_alg_sizes). ss is always 32 bytes:
 * HQC's 64-byte secret is hashed down so every component yields a uniform key.
 * Returns 0 on success. */
int moor_kem_keygen_alg(moor_kem_alg_t alg, uint8_t *pk, uint8_t *sk);
int moor_kem_encapsulate_alg(moor_kem_alg_t alg, uint8_t *ct, uint8_t *ss,
                             const uint8_t *pk);
int moor_kem_decapsulate_alg(moor_kem_alg_t alg, uint8_t *ss, const uint8_t *ct,
                             const uint8_t *sk);

/* ---- Trust-root triple-hybrid KEM: ML-KEM-768 + HQC-192 ----
 * X25519 is contributed by the Noise/link layer; this composes the two PQ
 * KEMs into one 32-byte secret via BLAKE2b over BOTH shared secrets AND BOTH
 * ciphertexts (X-Wing-style binding). A cryptanalytic or side-channel break of
 * either KEM alone does not reveal the combined secret. Keys/ciphertexts are
 * the ML-KEM part concatenated with the HQC part, in that order. */
#define MOOR_HYBRID_PK_LEN  (MOOR_KEM_PK_LEN + MOOR_HQC192_PK_LEN)  /* 1184 + 4522 */
#define MOOR_HYBRID_SK_LEN  (MOOR_KEM_SK_LEN + MOOR_HQC192_SK_LEN)  /* 2400 + 4586 */
#define MOOR_HYBRID_CT_LEN  (MOOR_KEM_CT_LEN + MOOR_HQC192_CT_LEN)  /* 1088 + 8978 */
#define MOOR_HYBRID_SS_LEN  32

int moor_kem_hybrid_keygen(uint8_t *pk, uint8_t *sk);
int moor_kem_hybrid_encapsulate(uint8_t *ct, uint8_t *ss, const uint8_t *pk);
int moor_kem_hybrid_decapsulate(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);

#endif /* MOOR_KEM_H */
