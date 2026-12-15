# Copyright (c) 2026 The Marscoin Core developers
# Distributed under the MIT software license, see the accompanying
# file LICENCE or http://www.opensource.org/licenses/mit-license.php.
"""ctypes bindings for vendored FIPS 205 SLH-DSA-SHA2-128s (slhdsa-c a0fc1ff2).

Provides fail-closed key generation, pure FIPS 205 signing/verification with
Marscoin's P2WPQH context string ("marscoin-p2wpqh-v1"), and internal FIPS 205
entry points for NIST ACVP KAT verification (WO-028 / D-04).
"""

import ctypes
from ctypes import c_char_p, c_int, c_size_t, c_void_p, create_string_buffer
import os
import sys
from typing import Optional, Tuple

from .logging import get_logger

_logger = get_logger(__name__)

# Consensus parameter set table (D-04 / doc/quantum-signatures-sphincs-v1.md)
PARAM_SET_SLH_DSA_SHA2_128S = 0x01
P2WPQH_SIGNING_CONTEXT = b"marscoin-p2wpqh-v1"
PUBKEY_SIZE = 32
PRIVKEY_SIZE = 64
SIG_SIZE = 7856
SEED_SIZE = 16


class SlhDsaError(Exception):
    """Base error for SLH-DSA operations."""


class SlhDsaUnavailable(SlhDsaError):
    """Raised when the native libslhdsa shared library is not available."""


_lib = None
_lib_load_attempted = False
_lib_load_error: Optional[str] = None


def _candidate_library_paths():
    here = os.path.dirname(os.path.abspath(__file__))
    meipass = getattr(sys, '_MEIPASS', None)
    if sys.platform == 'darwin':
        name = 'libslhdsa.dylib'
    elif sys.platform in ('windows', 'win32'):
        name = 'libslhdsa.dll'
    elif 'ANDROID_DATA' in os.environ:
        return ('libslhdsa.so',)
    else:
        name = 'libslhdsa.so'

    candidates = [os.path.join(here, name)]
    if meipass:
        candidates.append(os.path.join(meipass, 'electrum_mars', name))
        candidates.append(os.path.join(meipass, name))
    candidates.append(name)
    return tuple(candidates)


def _load_library():
    global _lib, _lib_load_attempted, _lib_load_error
    if _lib_load_attempted:
        return _lib
    _lib_load_attempted = True

    exceptions = []
    lib = None
    for path in _candidate_library_paths():
        try:
            lib = ctypes.cdll.LoadLibrary(path)
            break
        except BaseException as e:
            exceptions.append(f"{path}: {e}")

    if lib is None:
        _lib_load_error = (
            "libslhdsa native library failed to load "
            f"(build it with contrib/make_libslhdsa.sh): {exceptions}"
        )
        _logger.warning(_lib_load_error)
        return None

    try:
        lib.marscoin_slh128s_pk_sz.argtypes = []
        lib.marscoin_slh128s_pk_sz.restype = c_size_t

        lib.marscoin_slh128s_sk_sz.argtypes = []
        lib.marscoin_slh128s_sk_sz.restype = c_size_t

        lib.marscoin_slh128s_sig_sz.argtypes = []
        lib.marscoin_slh128s_sig_sz.restype = c_size_t

        lib.marscoin_slh128s_keygen_internal.argtypes = [
            c_void_p, c_void_p, c_char_p, c_char_p, c_char_p,
        ]
        lib.marscoin_slh128s_keygen_internal.restype = c_int

        lib.marscoin_slh128s_sign.argtypes = [
            c_void_p, c_char_p, c_size_t, c_char_p, c_size_t, c_char_p, c_char_p,
        ]
        lib.marscoin_slh128s_sign.restype = c_size_t

        lib.marscoin_slh128s_verify.argtypes = [
            c_char_p, c_size_t, c_char_p, c_size_t, c_char_p, c_size_t, c_char_p,
        ]
        lib.marscoin_slh128s_verify.restype = c_int

        lib.marscoin_slh128s_sign_internal.argtypes = [
            c_void_p, c_char_p, c_size_t, c_char_p, c_char_p,
        ]
        lib.marscoin_slh128s_sign_internal.restype = c_size_t

        lib.marscoin_slh128s_verify_internal.argtypes = [
            c_char_p, c_size_t, c_char_p, c_size_t, c_char_p,
        ]
        lib.marscoin_slh128s_verify_internal.restype = c_int

        if (lib.marscoin_slh128s_pk_sz() != PUBKEY_SIZE or
                lib.marscoin_slh128s_sk_sz() != PRIVKEY_SIZE or
                lib.marscoin_slh128s_sig_sz() != SIG_SIZE):
            raise SlhDsaError("libslhdsa parameter sizes do not match SLH-DSA-SHA2-128s")
    except BaseException as e:
        _lib_load_error = f"libslhdsa symbol/ABI validation failed: {e}"
        _logger.error(_lib_load_error)
        return None

    _lib = lib
    return _lib


def is_available() -> bool:
    return _load_library() is not None


def _require_lib():
    lib = _load_library()
    if lib is None:
        raise SlhDsaUnavailable(_lib_load_error or "libslhdsa is not available")
    return lib


def keygen_from_seeds(sk_seed: bytes, sk_prf: bytes, pk_seed: bytes) -> Tuple[bytes, bytes]:
    """FIPS 205 Algorithm 18 deterministic SLH-DSA-SHA2-128s keygen -> (pubkey, privkey)."""
    if (len(sk_seed) != SEED_SIZE or len(sk_prf) != SEED_SIZE or len(pk_seed) != SEED_SIZE):
        raise ValueError(f"SLH-DSA-SHA2-128s seeds must each be {SEED_SIZE} bytes")
    lib = _require_lib()
    sk_buf = create_string_buffer(PRIVKEY_SIZE)
    pk_buf = create_string_buffer(PUBKEY_SIZE)
    rc = lib.marscoin_slh128s_keygen_internal(sk_buf, pk_buf, sk_seed, sk_prf, pk_seed)
    if rc != 0:
        raise SlhDsaError(f"slh_keygen_internal failed (rc={rc})")
    return pk_buf.raw, sk_buf.raw


def keygen() -> Tuple[bytes, bytes]:
    """Generate a random SLH-DSA-SHA2-128s keypair -> (pubkey, privkey)."""
    return keygen_from_seeds(os.urandom(SEED_SIZE), os.urandom(SEED_SIZE), os.urandom(SEED_SIZE))


def sign_internal(privkey: bytes, message: bytes, *, addrnd: Optional[bytes] = None) -> bytes:
    """FIPS 205 internal sign (no context framing; used for NIST ACVP KATs)."""
    if len(privkey) != PRIVKEY_SIZE:
        raise ValueError(f"privkey must be {PRIVKEY_SIZE} bytes")
    if addrnd is not None and len(addrnd) != SEED_SIZE:
        raise ValueError(f"addrnd must be {SEED_SIZE} bytes or None")
    lib = _require_lib()
    sig_buf = create_string_buffer(SIG_SIZE)
    msg_ptr = message if len(message) > 0 else b""
    sig_len = lib.marscoin_slh128s_sign_internal(
        sig_buf, msg_ptr, len(message), privkey, addrnd,
    )
    if sig_len != SIG_SIZE:
        raise SlhDsaError(f"slh_sign_internal failed (len={sig_len})")
    return sig_buf.raw


def verify_internal(pubkey: bytes, message: bytes, signature: bytes) -> bool:
    """FIPS 205 internal verify (no context framing; used for NIST ACVP KATs)."""
    if len(pubkey) != PUBKEY_SIZE or len(signature) != SIG_SIZE:
        return False
    lib = _require_lib()
    msg_ptr = message if len(message) > 0 else b""
    return lib.marscoin_slh128s_verify_internal(
        msg_ptr, len(message), signature, len(signature), pubkey,
    ) == 1


def sign_pure_raw(
    privkey: bytes,
    message: bytes,
    *,
    context: bytes = b"",
    addrnd: Optional[bytes] = None,
) -> bytes:
    """Raw FIPS 205 pure SLH-DSA-SHA2-128s sign returning 7,856-byte signature (no param-set prefix)."""
    if len(privkey) != PRIVKEY_SIZE:
        raise ValueError(f"privkey must be {PRIVKEY_SIZE} bytes")
    if len(context) > 255:
        raise ValueError("FIPS 205 context length must be <= 255 bytes")
    if addrnd is not None and len(addrnd) != SEED_SIZE:
        raise ValueError(f"addrnd must be {SEED_SIZE} bytes or None")
    lib = _require_lib()
    sig_buf = create_string_buffer(SIG_SIZE)
    msg_ptr = message if len(message) > 0 else b""
    ctx_ptr = context if len(context) > 0 else b""
    sig_len = lib.marscoin_slh128s_sign(
        sig_buf, msg_ptr, len(message), ctx_ptr, len(context), privkey, addrnd,
    )
    if sig_len != SIG_SIZE:
        raise SlhDsaError(f"slh_sign failed (len={sig_len})")
    return sig_buf.raw


def verify_pure_raw(
    pubkey: bytes,
    message: bytes,
    signature: bytes,
    *,
    context: bytes = b"",
) -> bool:
    """Raw FIPS 205 pure SLH-DSA-SHA2-128s verify on 7,856-byte signature (no param-set prefix)."""
    if len(pubkey) != PUBKEY_SIZE or len(signature) != SIG_SIZE or len(context) > 255:
        return False
    lib = _require_lib()
    msg_ptr = message if len(message) > 0 else b""
    ctx_ptr = context if len(context) > 0 else b""
    return lib.marscoin_slh128s_verify(
        msg_ptr, len(message), signature, len(signature), ctx_ptr, len(context), pubkey,
    ) == 1


def sign_message(
    privkey: bytes,
    message: bytes,
    *,
    param_set_id: int = PARAM_SET_SLH_DSA_SHA2_128S,
    context: bytes = P2WPQH_SIGNING_CONTEXT,
    addrnd: Optional[bytes] = None,
    deterministic: bool = False,
) -> bytes:
    """Pure FIPS 205 SLH-DSA-SHA2-128s sign returning canonical payload: param_set_id || sig (7,857 B).

    Hedged with fresh 16-byte OS randomness by default; pass deterministic=True
    for deterministic signing or explicit 16-byte addrnd for reproducible tests.
    """
    if param_set_id != PARAM_SET_SLH_DSA_SHA2_128S:
        raise ValueError(f"Unsupported PQ parameter set id: 0x{param_set_id:02x}")
    if len(privkey) != PRIVKEY_SIZE:
        raise ValueError(f"privkey must be {PRIVKEY_SIZE} bytes")
    if len(message) == 0:
        raise ValueError("message must not be empty")
    if len(context) > 255:
        raise ValueError("FIPS 205 context length must be <= 255 bytes")
    if deterministic and addrnd is not None:
        raise ValueError("cannot specify both deterministic=True and addrnd")
    if not deterministic and addrnd is None:
        addrnd = os.urandom(SEED_SIZE)
    if addrnd is not None and len(addrnd) != SEED_SIZE:
        raise ValueError(f"addrnd must be {SEED_SIZE} bytes")

    lib = _require_lib()
    sig_buf = create_string_buffer(SIG_SIZE)
    sig_len = lib.marscoin_slh128s_sign(
        sig_buf, message, len(message), context, len(context), privkey, addrnd,
    )
    if sig_len != SIG_SIZE:
        raise SlhDsaError(f"slh_sign failed (len={sig_len})")
    return bytes([param_set_id]) + sig_buf.raw


def verify_message(
    pubkey: bytes,
    message: bytes,
    payload: bytes,
    *,
    param_set_id: int = PARAM_SET_SLH_DSA_SHA2_128S,
    context: bytes = P2WPQH_SIGNING_CONTEXT,
) -> bool:
    """Pure FIPS 205 SLH-DSA-SHA2-128s verify on canonical payload (param_set_id || 7,856 B sig).

    Fail-closed: returns False on any length/parameter-set mismatch.
    """
    if param_set_id != PARAM_SET_SLH_DSA_SHA2_128S:
        return False
    if len(pubkey) != PUBKEY_SIZE or len(message) == 0 or len(context) > 255:
        return False
    if len(payload) != 1 + SIG_SIZE or payload[0] != param_set_id:
        return False
    lib = _require_lib()
    sig = payload[1:]
    return lib.marscoin_slh128s_verify(
        message, len(message), sig, len(sig), context, len(context), pubkey,
    ) == 1
