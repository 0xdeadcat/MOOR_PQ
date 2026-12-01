/*
 * MOOR -- Crypto-suite registry (cryptographic agility)
 *
 * One-byte suite identifiers negotiated in the CREATE handshake and advertised
 * in the consensus, so the network can migrate algorithms (raise lattice
 * margins, add a non-lattice hedge, retire a scheme) WITHOUT a flag-day.
 *
 * Rationale (Anthropic 2026 "Galactic ... module lattices" result): MOOR's PQ
 * layer is entirely structured-lattice (ML-KEM / ML-DSA / Falcon). The result
 * is asymptotic only, not a practical break -- but it argues for (a) agility,
 * so parameters/algorithms are negotiable, and (b) assumption diversity on the
 * long-lived trust roots. Suite 0x02 adds a CODE-BASED KEM (HQC-192) as a third
 * hybrid leg for DA/HS keys, so a break of the lattice family alone cannot
 * recover those secrets. FrodoKEM (unstructured LWE) holds a reserved ID for a
 * future second hedge.
 *
 * Values are permanent once assigned (they appear on the wire). Never reuse.
 */
#ifndef MOOR_CRYPTO_SUITE_H
#define MOOR_CRYPTO_SUITE_H

#include <stdint.h>
#include <stddef.h>

typedef enum {
    MOOR_SUITE_INVALID                 = 0x00,
    MOOR_SUITE_X25519_MLKEM768         = 0x01, /* current default, per-circuit */
    MOOR_SUITE_X25519_MLKEM768_HQC192  = 0x02, /* trust-root triple-hybrid: + code-based HQC hedge */
    MOOR_SUITE_X25519_MLKEM1024        = 0x03, /* high-margin long-lived keys (reserved, impl pending) */
    MOOR_SUITE_FRODO976_RESERVED       = 0x7E, /* reserved: unstructured-LWE hedge (impl pending) */
} moor_crypto_suite_t;

/* KEM building blocks a suite composes. */
typedef enum {
    MOOR_KEM_ALG_MLKEM768 = 1,
    MOOR_KEM_ALG_HQC192   = 2,
} moor_kem_alg_t;

/* Human-readable suite name (never NULL; "unknown" for unassigned). */
const char *moor_suite_name(moor_crypto_suite_t s);

/* 1 if this build can actually run the suite, 0 otherwise (reserved IDs -> 0). */
int moor_suite_is_supported(moor_crypto_suite_t s);

/* Component sizes for a KEM algorithm. Any out-pointer may be NULL.
 * Returns 0 on success, -1 for an unknown algorithm. */
int moor_kem_alg_sizes(moor_kem_alg_t alg,
                       size_t *pk_len, size_t *ct_len,
                       size_t *sk_len, size_t *ss_len);

#endif /* MOOR_CRYPTO_SUITE_H */
