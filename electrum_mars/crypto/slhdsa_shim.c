/*
 * Thin C ABI shim over vendored pq-code-package/slhdsa-c (commit a0fc1ff2)
 * for Marscoin P2WPQH (FIPS 205 SLH-DSA-SHA2-128s, parameter set 0x01).
 *
 * SPDX-License-Identifier: MIT
 */

#include <stddef.h>
#include <stdint.h>

#include "slhdsa/slh_dsa.h"

#if defined(_WIN32) || defined(__CYGWIN__)
#define MARSLH_API __declspec(dllexport)
#else
#define MARSLH_API __attribute__((visibility("default")))
#endif

MARSLH_API size_t marscoin_slh128s_pk_sz(void)
{
    return slh_pk_sz(&slh_dsa_sha2_128s);
}

MARSLH_API size_t marscoin_slh128s_sk_sz(void)
{
    return slh_sk_sz(&slh_dsa_sha2_128s);
}

MARSLH_API size_t marscoin_slh128s_sig_sz(void)
{
    return slh_sig_sz(&slh_dsa_sha2_128s);
}

MARSLH_API int marscoin_slh128s_keygen_internal(
    uint8_t *sk,
    uint8_t *pk,
    const uint8_t *sk_seed,
    const uint8_t *sk_prf,
    const uint8_t *pk_seed)
{
    if (!sk || !pk || !sk_seed || !sk_prf || !pk_seed) {
        return -1;
    }
    return slh_keygen_internal(sk, pk, sk_seed, sk_prf, pk_seed, &slh_dsa_sha2_128s);
}

MARSLH_API size_t marscoin_slh128s_sign(
    uint8_t *sig,
    const uint8_t *m,
    size_t m_sz,
    const uint8_t *ctx,
    size_t ctx_sz,
    const uint8_t *sk,
    const uint8_t *addrnd)
{
    if (!sig || (!m && m_sz > 0) || (!ctx && ctx_sz > 0) || !sk) {
        return 0;
    }
    return slh_sign(sig, m, m_sz, ctx, ctx_sz, sk, addrnd, &slh_dsa_sha2_128s);
}

MARSLH_API int marscoin_slh128s_verify(
    const uint8_t *m,
    size_t m_sz,
    const uint8_t *sig,
    size_t sig_sz,
    const uint8_t *ctx,
    size_t ctx_sz,
    const uint8_t *pk)
{
    if ((!m && m_sz > 0) || !sig || (!ctx && ctx_sz > 0) || !pk) {
        return 0;
    }
    return slh_verify(m, m_sz, sig, sig_sz, ctx, ctx_sz, pk, &slh_dsa_sha2_128s);
}

MARSLH_API size_t marscoin_slh128s_sign_internal(
    uint8_t *sig,
    const uint8_t *m,
    size_t m_sz,
    const uint8_t *sk,
    const uint8_t *addrnd)
{
    if (!sig || (!m && m_sz > 0) || !sk) {
        return 0;
    }
    return slh_sign_internal(sig, m, m_sz, sk, addrnd, &slh_dsa_sha2_128s);
}

MARSLH_API int marscoin_slh128s_verify_internal(
    const uint8_t *m,
    size_t m_sz,
    const uint8_t *sig,
    size_t sig_sz,
    const uint8_t *pk)
{
    if ((!m && m_sz > 0) || !sig || !pk) {
        return 0;
    }
    return slh_verify_internal(m, m_sz, sig, sig_sz, pk, &slh_dsa_sha2_128s);
}
