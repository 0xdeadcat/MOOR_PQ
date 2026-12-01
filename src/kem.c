/*
 * MOOR -- KEM wrapper around PQClean ML-KEM-768 (FIPS 203)
 */
#include "moor/moor.h"
#include "moor/crypto_suite.h"
#include "ml_kem_768/api.h"
#include "hqc_192/api.h"
#include <sodium.h>

int moor_kem_keygen(uint8_t *pk, uint8_t *sk) {
    if (!pk || !sk) return -1;
    int ret = PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair(pk, sk);
    if (ret != 0) {
        sodium_memzero(pk, MOOR_KEM_PK_LEN);
        sodium_memzero(sk, MOOR_KEM_SK_LEN);
    }
    return ret;
}

int moor_kem_encapsulate(uint8_t *ct, uint8_t *ss, const uint8_t *pk) {
    if (!ct || !ss || !pk) return -1;
    int ret = PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc(ct, ss, pk);
    if (ret != 0) {
        sodium_memzero(ct, MOOR_KEM_CT_LEN);
        sodium_memzero(ss, MOOR_KEM_SS_LEN);
    }
    return ret;
}

int moor_kem_decapsulate(uint8_t *ss, const uint8_t *ct, const uint8_t *sk) {
    if (!ss || !ct || !sk) return -1;
    int ret = PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec(ss, ct, sk);
    if (ret != 0) {
        sodium_memzero(ss, MOOR_KEM_SS_LEN);
    }
    return ret;
}

/* ================================================================== *
 *  Crypto-agility: algorithm-dispatched KEM + trust-root hybrid       *
 * ================================================================== */

const char *moor_suite_name(moor_crypto_suite_t s) {
    switch (s) {
        case MOOR_SUITE_X25519_MLKEM768:        return "X25519+ML-KEM-768";
        case MOOR_SUITE_X25519_MLKEM768_HQC192: return "X25519+ML-KEM-768+HQC-192";
        case MOOR_SUITE_X25519_MLKEM1024:       return "X25519+ML-KEM-1024";
        case MOOR_SUITE_FRODO976_RESERVED:      return "FrodoKEM-976 (reserved)";
        default:                                return "unknown";
    }
}

int moor_suite_is_supported(moor_crypto_suite_t s) {
    switch (s) {
        case MOOR_SUITE_X25519_MLKEM768:        return 1;
        case MOOR_SUITE_X25519_MLKEM768_HQC192: return 1;
        default:                                return 0;  /* reserved / impl pending */
    }
}

int moor_kem_alg_sizes(moor_kem_alg_t alg,
                       size_t *pk_len, size_t *ct_len,
                       size_t *sk_len, size_t *ss_len) {
    size_t pk, ct, sk;
    switch (alg) {
        case MOOR_KEM_ALG_MLKEM768:
            pk = MOOR_KEM_PK_LEN; ct = MOOR_KEM_CT_LEN; sk = MOOR_KEM_SK_LEN; break;
        case MOOR_KEM_ALG_HQC192:
            pk = MOOR_HQC192_PK_LEN; ct = MOOR_HQC192_CT_LEN; sk = MOOR_HQC192_SK_LEN; break;
        default:
            return -1;
    }
    if (pk_len) *pk_len = pk;
    if (ct_len) *ct_len = ct;
    if (sk_len) *sk_len = sk;
    if (ss_len) *ss_len = MOOR_KEM_SS_LEN;  /* uniform 32 after per-alg reduction */
    return 0;
}

/* Reduce a component's native shared secret to a uniform 32 bytes. ML-KEM
 * already emits 32; HQC emits 64, which we hash down with a labelled BLAKE2b. */
static int hqc_ss_reduce(uint8_t out32[32], const uint8_t ss64[MOOR_HQC192_SS_LEN]) {
    static const char label[] = "moor-hqc192-ss";
    crypto_generichash_state st;
    if (crypto_generichash_init(&st, NULL, 0, 32) != 0) return -1;
    crypto_generichash_update(&st, (const uint8_t *)label, sizeof(label) - 1);
    crypto_generichash_update(&st, ss64, MOOR_HQC192_SS_LEN);
    crypto_generichash_final(&st, out32, 32);
    return 0;
}

int moor_kem_keygen_alg(moor_kem_alg_t alg, uint8_t *pk, uint8_t *sk) {
    if (!pk || !sk) return -1;
    switch (alg) {
        case MOOR_KEM_ALG_MLKEM768:
            return PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair(pk, sk);
        case MOOR_KEM_ALG_HQC192:
            return PQCLEAN_HQC192_CLEAN_crypto_kem_keypair(pk, sk);
        default:
            return -1;
    }
}

int moor_kem_encapsulate_alg(moor_kem_alg_t alg, uint8_t *ct, uint8_t *ss,
                             const uint8_t *pk) {
    if (!ct || !ss || !pk) return -1;
    if (alg == MOOR_KEM_ALG_MLKEM768) {
        return PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc(ct, ss, pk);
    } else if (alg == MOOR_KEM_ALG_HQC192) {
        uint8_t ss64[MOOR_HQC192_SS_LEN];
        int ret = PQCLEAN_HQC192_CLEAN_crypto_kem_enc(ct, ss64, pk);
        if (ret == 0) ret = hqc_ss_reduce(ss, ss64);
        sodium_memzero(ss64, sizeof(ss64));
        if (ret != 0) sodium_memzero(ss, MOOR_KEM_SS_LEN);
        return ret;
    }
    return -1;
}

int moor_kem_decapsulate_alg(moor_kem_alg_t alg, uint8_t *ss, const uint8_t *ct,
                             const uint8_t *sk) {
    if (!ss || !ct || !sk) return -1;
    if (alg == MOOR_KEM_ALG_MLKEM768) {
        return PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec(ss, ct, sk);
    } else if (alg == MOOR_KEM_ALG_HQC192) {
        uint8_t ss64[MOOR_HQC192_SS_LEN];
        int ret = PQCLEAN_HQC192_CLEAN_crypto_kem_dec(ss64, ct, sk);
        if (ret == 0) ret = hqc_ss_reduce(ss, ss64);
        sodium_memzero(ss64, sizeof(ss64));
        if (ret != 0) sodium_memzero(ss, MOOR_KEM_SS_LEN);
        return ret;
    }
    return -1;
}

/* ---- Trust-root triple-hybrid: ML-KEM-768 || HQC-192 ---- */

/* Combine both KEMs into one 32-byte secret. Binds BOTH shared secrets and
 * BOTH ciphertexts (X-Wing style): a tampered or substituted ciphertext on
 * either leg changes the output, and recovering it needs BOTH KEMs broken. */
static int hybrid_combine(uint8_t ss_out[MOOR_HYBRID_SS_LEN],
                          const uint8_t mlkem_ss[MOOR_KEM_SS_LEN],
                          const uint8_t hqc_ss[MOOR_HQC192_SS_LEN],
                          const uint8_t *ct /* full hybrid ciphertext */) {
    static const char label[] = "moor-hybrid-kem-v1";
    crypto_generichash_state st;
    if (crypto_generichash_init(&st, NULL, 0, MOOR_HYBRID_SS_LEN) != 0) return -1;
    crypto_generichash_update(&st, (const uint8_t *)label, sizeof(label) - 1);
    crypto_generichash_update(&st, mlkem_ss, MOOR_KEM_SS_LEN);
    crypto_generichash_update(&st, hqc_ss, MOOR_HQC192_SS_LEN);
    crypto_generichash_update(&st, ct, MOOR_HYBRID_CT_LEN);  /* both cts, in order */
    crypto_generichash_final(&st, ss_out, MOOR_HYBRID_SS_LEN);
    return 0;
}

int moor_kem_hybrid_keygen(uint8_t *pk, uint8_t *sk) {
    if (!pk || !sk) return -1;
    if (PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair(pk, sk) != 0) return -1;
    if (PQCLEAN_HQC192_CLEAN_crypto_kem_keypair(pk + MOOR_KEM_PK_LEN,
                                                sk + MOOR_KEM_SK_LEN) != 0) {
        sodium_memzero(pk, MOOR_HYBRID_PK_LEN);
        sodium_memzero(sk, MOOR_HYBRID_SK_LEN);
        return -1;
    }
    return 0;
}

int moor_kem_hybrid_encapsulate(uint8_t *ct, uint8_t *ss, const uint8_t *pk) {
    if (!ct || !ss || !pk) return -1;
    uint8_t mlkem_ss[MOOR_KEM_SS_LEN];
    uint8_t hqc_ss[MOOR_HQC192_SS_LEN];
    int ret = -1;
    if (PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc(ct, mlkem_ss, pk) != 0) goto out;
    if (PQCLEAN_HQC192_CLEAN_crypto_kem_enc(ct + MOOR_KEM_CT_LEN, hqc_ss,
                                            pk + MOOR_KEM_PK_LEN) != 0) goto out;
    ret = hybrid_combine(ss, mlkem_ss, hqc_ss, ct);
out:
    sodium_memzero(mlkem_ss, sizeof(mlkem_ss));
    sodium_memzero(hqc_ss, sizeof(hqc_ss));
    if (ret != 0) { sodium_memzero(ct, MOOR_HYBRID_CT_LEN); sodium_memzero(ss, MOOR_HYBRID_SS_LEN); }
    return ret;
}

int moor_kem_hybrid_decapsulate(uint8_t *ss, const uint8_t *ct, const uint8_t *sk) {
    if (!ss || !ct || !sk) return -1;
    uint8_t mlkem_ss[MOOR_KEM_SS_LEN];
    uint8_t hqc_ss[MOOR_HQC192_SS_LEN];
    int ret = -1;
    /* Both KEMs use implicit rejection: a bad ct yields a pseudo-random secret
     * rather than an error, so the combiner (which binds the ct) is what makes
     * a tampered ciphertext produce a different, useless shared secret. */
    if (PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec(mlkem_ss, ct, sk) != 0) goto out;
    if (PQCLEAN_HQC192_CLEAN_crypto_kem_dec(hqc_ss, ct + MOOR_KEM_CT_LEN,
                                            sk + MOOR_KEM_SK_LEN) != 0) goto out;
    ret = hybrid_combine(ss, mlkem_ss, hqc_ss, ct);
out:
    sodium_memzero(mlkem_ss, sizeof(mlkem_ss));
    sodium_memzero(hqc_ss, sizeof(hqc_ss));
    if (ret != 0) sodium_memzero(ss, MOOR_HYBRID_SS_LEN);
    return ret;
}
