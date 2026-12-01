/*
 * MOOR -- Signature wrapper around PQClean ML-DSA-65 (FIPS 204)
 */
#include "moor/moor.h"
#include "ml_dsa_65/api.h"
#include "slhdsa_192s/api.h"

int moor_mldsa_keygen(uint8_t *pk, uint8_t *sk) {
    if (!pk || !sk) return -1;
    return PQCLEAN_MLDSA65_CLEAN_crypto_sign_keypair(pk, sk);
}

int moor_mldsa_sign(uint8_t *sig, size_t *sig_len,
                    const uint8_t *msg, size_t msg_len,
                    const uint8_t *sk) {
    if (!sig || !sig_len || !msg || !sk) return -1;
    return PQCLEAN_MLDSA65_CLEAN_crypto_sign_signature_ctx(
        sig, sig_len, msg, msg_len, NULL, 0, sk);
}

int moor_mldsa_verify(const uint8_t *sig, size_t sig_len,
                      const uint8_t *msg, size_t msg_len,
                      const uint8_t *pk) {
    if (!sig || !msg || !pk) return -1;
    if (sig_len != MOOR_MLDSA_SIG_LEN) return -1;
    return PQCLEAN_MLDSA65_CLEAN_crypto_sign_verify_ctx(
        sig, sig_len, msg, msg_len, NULL, 0, pk);
}

/* ================================================================== *
 *  SLH-DSA (SPHINCS+-SHA2-192s-simple) + trust-root hybrid signature  *
 * ================================================================== */

int moor_slhdsa_keygen(uint8_t *pk, uint8_t *sk) {
    if (!pk || !sk) return -1;
    return PQCLEAN_SPHINCSSHA2192SSIMPLE_CLEAN_crypto_sign_keypair(pk, sk);
}

int moor_slhdsa_sign(uint8_t *sig, size_t *sig_len,
                     const uint8_t *msg, size_t msg_len, const uint8_t *sk) {
    if (!sig || !sig_len || !msg || !sk) return -1;
    return PQCLEAN_SPHINCSSHA2192SSIMPLE_CLEAN_crypto_sign_signature(
        sig, sig_len, msg, msg_len, sk);
}

int moor_slhdsa_verify(const uint8_t *sig, size_t sig_len,
                       const uint8_t *msg, size_t msg_len, const uint8_t *pk) {
    if (!sig || !msg || !pk) return -1;
    if (sig_len != MOOR_SLHDSA_SIG_LEN) return -1;
    return PQCLEAN_SPHINCSSHA2192SSIMPLE_CLEAN_crypto_sign_verify(
        sig, sig_len, msg, msg_len, pk);
}

/* Trust-root hybrid: ML-DSA-65 || SLH-DSA-192s. Both fixed-length, so the
 * packed signature is mldsa_sig(3309) || slhdsa_sig(16224). Both must verify. */
int moor_sig_hybrid_keygen(uint8_t *pk, uint8_t *sk) {
    if (!pk || !sk) return -1;
    if (moor_mldsa_keygen(pk, sk) != 0) return -1;
    if (moor_slhdsa_keygen(pk + MOOR_MLDSA_PK_LEN, sk + MOOR_MLDSA_SK_LEN) != 0)
        return -1;
    return 0;
}

int moor_sig_hybrid_sign(uint8_t *sig, size_t *sig_len,
                         const uint8_t *msg, size_t msg_len, const uint8_t *sk) {
    if (!sig || !msg || !sk) return -1;
    size_t l1 = 0, l2 = 0;
    if (moor_mldsa_sign(sig, &l1, msg, msg_len, sk) != 0) return -1;
    if (l1 != MOOR_MLDSA_SIG_LEN) return -1;  /* ML-DSA sigs are fixed-length */
    if (moor_slhdsa_sign(sig + MOOR_MLDSA_SIG_LEN, &l2, msg, msg_len,
                         sk + MOOR_MLDSA_SK_LEN) != 0) return -1;
    if (l2 != MOOR_SLHDSA_SIG_LEN) return -1;
    if (sig_len) *sig_len = MOOR_HYBRID_SIG_LEN;
    return 0;
}

int moor_sig_hybrid_verify(const uint8_t *sig, size_t sig_len,
                           const uint8_t *msg, size_t msg_len, const uint8_t *pk) {
    if (!sig || !msg || !pk) return -1;
    if (sig_len != MOOR_HYBRID_SIG_LEN) return -1;
    /* BOTH must verify -- a forgery requires breaking lattice AND hash-based. */
    if (moor_mldsa_verify(sig, MOOR_MLDSA_SIG_LEN, msg, msg_len, pk) != 0)
        return -1;
    if (moor_slhdsa_verify(sig + MOOR_MLDSA_SIG_LEN, MOOR_SLHDSA_SIG_LEN,
                           msg, msg_len, pk + MOOR_MLDSA_PK_LEN) != 0)
        return -1;
    return 0;
}
