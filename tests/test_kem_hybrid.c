/*
 * test_kem_hybrid -- crypto-agility KEM layer:
 *   - ML-KEM-768 and HQC-192 round-trips via the alg dispatch
 *   - trust-root hybrid (ML-KEM-768 + HQC-192) round-trip
 *   - tamper tests: flipping a byte in EITHER ciphertext leg must change the
 *     combined secret (proves both legs are bound)
 *   - suite registry sanity
 */
#include <stdio.h>
#include <string.h>
#include <sodium.h>
#include "moor/kem.h"
#include "moor/sig.h"
#include "moor/crypto_suite.h"

static int fails = 0;
#define CHECK(cond, msg) do { \
    if (cond) { printf("  ok   %s\n", msg); } \
    else      { printf("  FAIL %s\n", msg); fails++; } \
} while (0)

static int alg_roundtrip(moor_kem_alg_t alg, const char *name) {
    size_t pkl, ctl, skl, ssl;
    if (moor_kem_alg_sizes(alg, &pkl, &ctl, &skl, &ssl) != 0) {
        printf("  FAIL %s: sizes\n", name); fails++; return -1;
    }
    unsigned char *pk = malloc(pkl), *sk = malloc(skl), *ct = malloc(ctl);
    unsigned char ssa[32], ssb[32];
    int ok = (moor_kem_keygen_alg(alg, pk, sk) == 0)
          && (moor_kem_encapsulate_alg(alg, ct, ssa, pk) == 0)
          && (moor_kem_decapsulate_alg(alg, ssb, ct, sk) == 0);
    char buf[64]; snprintf(buf, sizeof buf, "%s round-trip, shared secret matches", name);
    CHECK(ok && ssl == 32 && memcmp(ssa, ssb, 32) == 0, buf);
    free(pk); free(sk); free(ct);
    return 0;
}

int main(void) {
    if (sodium_init() < 0) { printf("sodium_init failed\n"); return 2; }
    printf("== alg-dispatched KEMs ==\n");
    alg_roundtrip(MOOR_KEM_ALG_MLKEM768, "ML-KEM-768");
    alg_roundtrip(MOOR_KEM_ALG_HQC192,   "HQC-192");

    printf("== trust-root hybrid (ML-KEM-768 + HQC-192) ==\n");
    unsigned char *pk = malloc(MOOR_HYBRID_PK_LEN);
    unsigned char *sk = malloc(MOOR_HYBRID_SK_LEN);
    unsigned char *ct = malloc(MOOR_HYBRID_CT_LEN);
    unsigned char ssE[32], ssD[32], ssT[32];

    CHECK(moor_kem_hybrid_keygen(pk, sk) == 0, "hybrid keygen");
    CHECK(moor_kem_hybrid_encapsulate(ct, ssE, pk) == 0, "hybrid encapsulate");
    CHECK(moor_kem_hybrid_decapsulate(ssD, ct, sk) == 0, "hybrid decapsulate");
    CHECK(memcmp(ssE, ssD, 32) == 0, "hybrid shared secret matches end-to-end");

    /* Tamper the ML-KEM leg (first byte of ct). */
    ct[0] ^= 0x01;
    moor_kem_hybrid_decapsulate(ssT, ct, sk);
    CHECK(memcmp(ssT, ssE, 32) != 0, "tamper ML-KEM ciphertext -> different secret");
    ct[0] ^= 0x01; /* restore */

    /* Tamper the HQC leg (first byte of the HQC ct segment). */
    ct[MOOR_KEM_CT_LEN] ^= 0x01;
    moor_kem_hybrid_decapsulate(ssT, ct, sk);
    CHECK(memcmp(ssT, ssE, 32) != 0, "tamper HQC ciphertext -> different secret");
    ct[MOOR_KEM_CT_LEN] ^= 0x01;

    printf("== suite registry ==\n");
    CHECK(moor_suite_is_supported(MOOR_SUITE_X25519_MLKEM768) == 1, "suite 0x01 supported");
    CHECK(moor_suite_is_supported(MOOR_SUITE_X25519_MLKEM768_HQC192) == 1, "suite 0x02 supported");
    CHECK(moor_suite_is_supported(MOOR_SUITE_X25519_MLKEM1024) == 0, "suite 0x03 reserved (unsupported)");
    CHECK(strcmp(moor_suite_name(MOOR_SUITE_X25519_MLKEM768_HQC192),
                 "X25519+ML-KEM-768+HQC-192") == 0, "suite 0x02 name");
    CHECK(MOOR_HYBRID_PK_LEN == 1184 + 4522 && MOOR_HYBRID_CT_LEN == 1088 + 8978,
          "hybrid sizes = ML-KEM || HQC-192");

    free(pk); free(sk); free(ct);

    printf("== trust-root hybrid signature (ML-DSA-65 + SLH-DSA-192s) ==\n");
    {
        unsigned char *spk = malloc(MOOR_HYBRID_SIG_PK_LEN);
        unsigned char *ssk = malloc(MOOR_HYBRID_SIG_SK_LEN);
        unsigned char *sig = malloc(MOOR_HYBRID_SIG_LEN);
        const char *m1 = "moor trust-root attestation";
        const char *m2 = "moor trust-root attestatioN"; /* 1 bit different */
        size_t slen = 0;

        CHECK(moor_sig_hybrid_keygen(spk, ssk) == 0, "hybrid-sig keygen");
        CHECK(moor_sig_hybrid_sign(sig, &slen, (const unsigned char *)m1,
                                   strlen(m1), ssk) == 0 && slen == MOOR_HYBRID_SIG_LEN,
              "hybrid-sig sign (len = ML-DSA || SLH-DSA)");
        CHECK(moor_sig_hybrid_verify(sig, slen, (const unsigned char *)m1,
                                     strlen(m1), spk) == 0, "hybrid-sig verifies");
        CHECK(moor_sig_hybrid_verify(sig, slen, (const unsigned char *)m2,
                                     strlen(m2), spk) != 0, "wrong message rejected");

        /* Tamper the ML-DSA half -> must fail (both halves required). */
        sig[0] ^= 0x01;
        CHECK(moor_sig_hybrid_verify(sig, slen, (const unsigned char *)m1,
                                     strlen(m1), spk) != 0, "tamper ML-DSA sig rejected");
        sig[0] ^= 0x01;
        /* Tamper the SLH-DSA half -> must fail. */
        sig[MOOR_MLDSA_SIG_LEN] ^= 0x01;
        CHECK(moor_sig_hybrid_verify(sig, slen, (const unsigned char *)m1,
                                     strlen(m1), spk) != 0, "tamper SLH-DSA sig rejected");
        sig[MOOR_MLDSA_SIG_LEN] ^= 0x01;
        /* Sanity: restored signature verifies again. */
        CHECK(moor_sig_hybrid_verify(sig, slen, (const unsigned char *)m1,
                                     strlen(m1), spk) == 0, "restored sig verifies");
        free(spk); free(ssk); free(sig);
    }

    printf("\n%s (%d failure%s)\n", fails ? "FAILED" : "ALL PASS", fails, fails == 1 ? "" : "s");
    return fails ? 1 : 0;
}
