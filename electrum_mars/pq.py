# Copyright (c) 2026 The Marscoin Core developers
# Distributed under the MIT software license, see the accompanying
# file LICENCE or http://www.opensource.org/licenses/mit-license.php.
"""Marscoin Post-Quantum (v29.0 Stage 1) primitives for Electrum-Mars (WO-028).

Implements:
  - PQ HD v1 hash-only derivation (doc/quantum-pq-key-derivation-v1.md):
    HMAC-SHA512 root ("Marscoin PQ seed"), hardened-only children,
    HKDF-Expand-SHA512 ("Marscoin P2WPQH keygen" || param_set),
    SLIP-44 coin type 107' (mainnet) / 1' (testnets), mpqprv1 / mpqid1 Bech32m.
  - P2WPQH witness v2 program & Bech32m addresses (mars1z... / mqt1z...):
    untagged SHA256(param_set_id || pubkey), OP_2 <32B>.
  - SignatureHashPQ (doc/quantum-p2wpqh-sighash-v1.md) & 3-item witness framing.
  - Emergency Rescue MRC v1 commitment helper (WO-015 / doc/quantum-emergency-rescue-v1.md).
"""

import hashlib
import hmac
import math
import struct
from typing import Iterable, List, NamedTuple, Optional, Sequence, Tuple, Union

from . import constants, segwit_addr
from . import pq_slhdsa

# ---------------------------------------------------------------------------
# Consensus & derivation constants
# ---------------------------------------------------------------------------

HARDENED = 0x80000000

ROOT_HMAC_KEY = b"Marscoin PQ seed"
KEYGEN_INFO = b"Marscoin P2WPQH keygen"
NODE_HRP = "mpqprv"
NODE_ID_TAG = b"Marscoin/PQHD/node-id"
NODE_ID_HRP = "mpqid"

P2WPQH_WITNESS_VERSION = 2
P2WPQH_PROGRAM_SIZE = 32
PARAM_SET_SLH_DSA_SHA2_128S = pq_slhdsa.PARAM_SET_SLH_DSA_SHA2_128S
P2WPQH_SIGHASH_TAG = b"Marscoin/P2WPQH/sighash"

# BIP-341-style sighash types valid for P2WPQH
PQ_SIGHASH_DEFAULT = 0x00
PQ_SIGHASH_ALL = 0x01
PQ_SIGHASH_NONE = 0x02
PQ_SIGHASH_SINGLE = 0x03
PQ_SIGHASH_ANYONECANPAY = 0x80

# Exact serialized witness & weight budget for a P2WPQH (SLH-DSA-SHA2-128s) input:
#   Witness stack items = 3:
#     [0] sig_payload: 1B param_id + 7856B sig (+ 1B explicit hashtype worst-case = 7858B, 3B varint)
#     [1] param_id:    1B + 1B varint
#     [2] pubkey:      32B + 1B varint
#     + 1B stack item count = 1 + (3 + 7858) + (1 + 1) + (1 + 32) = 7897 bytes (DEFAULT: 7896 bytes)
#   Base input size = 32B txid + 4B vout + 1B empty scriptSig + 4B sequence = 41 bytes (164 WU)
#   Total input weight = 164 + 7897 = 8061 WU (ceil / 4 = 2016 vB)
P2WPQH_SIG_PAYLOAD_DEFAULT_LEN = 1 + pq_slhdsa.SIG_SIZE        # 7857 bytes
P2WPQH_SIG_PAYLOAD_EXPLICIT_LEN = 2 + pq_slhdsa.SIG_SIZE       # 7858 bytes
P2WPQH_WITNESS_SIZE_EST = 7897                                 # worst-case serialized witness bytes
P2WPQH_INPUT_WEIGHT_EST = 41 * 4 + P2WPQH_WITNESS_SIZE_EST     # 8061 WU (~2016 vB)
P2WPQH_INPUT_VBYTES_EST = (P2WPQH_INPUT_WEIGHT_EST + 3) // 4   # 2016 vB
P2WPQH_OUTPUT_SIZE = 43                                        # 8B value + 1B len + 34B OP_2 <32B>
MAX_STANDARD_TX_WEIGHT = 400_000                               # Marscoin Core D-11 limit

# Emergency Rescue v1 commitment constants (D-08 / WO-015)
RESCUE_COMMIT_MAGIC = b"MRC\x01"
RESCUE_COMMIT_BURN = 1_000_000  # 0.01 MARS (burned)
RESCUE_SECRET_KEY = 0x01
RESCUE_SECRET_BIP32_NODE = 0x02
RESCUE_SECRET_BIP32_SEED = 0x03
RESCUE_AID_TAG = b"Marscoin/Rescue/aid"
RESCUE_SDP_TAG = b"Marscoin/Rescue/sdp"


# ---------------------------------------------------------------------------
# Low-level hashing & serialization helpers
# ---------------------------------------------------------------------------

def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def tagged_hash(tag: bytes, msg: bytes) -> bytes:
    tag_h = _sha256(tag)
    return _sha256(tag_h + tag_h + msg)


def _compact_size(n: int) -> bytes:
    if n < 0xfd:
        return bytes([n])
    if n <= 0xffff:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xffffffff:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def _ser_script(script: bytes) -> bytes:
    return _compact_size(len(script)) + script


def _ser_txout(amount: int, script: bytes) -> bytes:
    return struct.pack("<q", amount) + _ser_script(script)


# ---------------------------------------------------------------------------
# PQ HD v1 (doc/quantum-pq-key-derivation-v1.md)
# ---------------------------------------------------------------------------

class PQHDNode(NamedTuple):
    """64-byte hash-only PQ HD node (32-byte key, 32-byte chaincode)."""
    key: bytes
    chaincode: bytes

    @classmethod
    def from_seed(cls, seed: bytes) -> "PQHDNode":
        if not (16 <= len(seed) <= 64):
            raise ValueError("PQ HD seed must be 16..64 bytes")
        digest = hmac.new(ROOT_HMAC_KEY, seed, hashlib.sha512).digest()
        return cls(key=digest[:32], chaincode=digest[32:])

    def derive_child(self, index: int) -> "PQHDNode":
        if not (index & HARDENED) or index < 0 or index > 0xffffffff:
            raise ValueError("PQ HD v1 only permits hardened child indices (>= 0x80000000)")
        data = b"\x00" + self.key + index.to_bytes(4, "big")
        digest = hmac.new(self.chaincode, data, hashlib.sha512).digest()
        return PQHDNode(key=digest[:32], chaincode=digest[32:])

    def derive_path(self, path: Union[str, Sequence[int]]) -> "PQHDNode":
        indices = parse_pq_path(path) if isinstance(path, str) else list(path)
        node = self
        for idx in indices:
            node = node.derive_child(idx)
        return node

    def keygen_seeds(self, param_set_id: int = PARAM_SET_SLH_DSA_SHA2_128S) -> Tuple[bytes, bytes, bytes]:
        if param_set_id != PARAM_SET_SLH_DSA_SHA2_128S:
            raise ValueError(f"Unsupported PQ parameter set id: 0x{param_set_id:02x}")
        n = pq_slhdsa.SEED_SIZE
        prk = self.key + self.chaincode
        info = KEYGEN_INFO + bytes([param_set_id])
        okm = b""
        block = b""
        counter = 1
        while len(okm) < 3 * n:
            block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha512).digest()
            okm += block
            counter += 1
        return okm[:n], okm[n:2 * n], okm[2 * n:3 * n]

    def derive_keypair(self, param_set_id: int = PARAM_SET_SLH_DSA_SHA2_128S) -> Tuple[bytes, bytes]:
        sk_seed, sk_prf, pk_seed = self.keygen_seeds(param_set_id)
        return pq_slhdsa.keygen_from_seeds(sk_seed, sk_prf, pk_seed)

    def encode(self) -> str:
        """Encode private node as Bech32m mpqprv1... string."""
        data5 = segwit_addr.convertbits(self.key + self.chaincode, 8, 5, True)
        assert data5 is not None
        return segwit_addr.bech32_encode(segwit_addr.Encoding.BECH32M, NODE_HRP, data5)

    @classmethod
    def decode(cls, encoded: str) -> "PQHDNode":
        enc, hrp, data5 = segwit_addr.bech32_decode(encoded, ignore_long_length=True)
        if enc != segwit_addr.Encoding.BECH32M or hrp != NODE_HRP or data5 is None:
            raise ValueError("Invalid mpqprv1 Bech32m node string")
        raw = segwit_addr.convertbits(data5, 5, 8, False)
        if raw is None or len(raw) != 64:
            raise ValueError("Invalid mpqprv1 payload length")
        b = bytes(raw)
        return cls(key=b[:32], chaincode=b[32:])

    def node_id(self) -> bytes:
        return tagged_hash(NODE_ID_TAG, self.key + self.chaincode)

    def encode_node_id(self) -> str:
        data5 = segwit_addr.convertbits(self.node_id(), 8, 5, True)
        assert data5 is not None
        return segwit_addr.bech32_encode(segwit_addr.Encoding.BECH32M, NODE_ID_HRP, data5)


def decode_pq_node_id(encoded: str) -> bytes:
    enc, hrp, data5 = segwit_addr.bech32_decode(encoded, ignore_long_length=True)
    if enc != segwit_addr.Encoding.BECH32M or hrp != NODE_ID_HRP or data5 is None:
        raise ValueError("Invalid mpqid1 Bech32m node id string")
    raw = segwit_addr.convertbits(data5, 5, 8, False)
    if raw is None or len(raw) != 32:
        raise ValueError("Invalid mpqid1 payload length")
    return bytes(raw)


def parse_pq_path(path: str) -> List[int]:
    """Parse hardened PQ HD path like 'm/107h/0h/0h/0h' or \"m/107'/0'/0'/0'\"."""
    parts = path.strip().split("/")
    if not parts or parts[0] != "m":
        raise ValueError(f"PQ HD path must start with 'm': {path!r}")
    indices: List[int] = []
    for part in parts[1:]:
        if not part:
            raise ValueError(f"Empty path segment in {path!r}")
        hardened = part[-1] in ("h", "H", "'")
        if not hardened:
            raise ValueError(f"PQ HD path segment must be hardened: {part!r}")
        idx = int(part[:-1])
        if idx < 0 or idx >= HARDENED:
            raise ValueError(f"PQ HD child index out of range: {idx}")
        indices.append(idx | HARDENED)
    return indices


def pq_key_path(coin_type: int, account: int, change: bool, index: int) -> List[int]:
    """Return canonical hardened 4-level path [coin', account', change', index']."""
    return [
        coin_type | HARDENED,
        account | HARDENED,
        (1 if change else 0) | HARDENED,
        index | HARDENED,
    ]


def pq_coin_type_for_net(net=None) -> int:
    if net is None:
        net = constants.net
    return getattr(net, "PQ_COIN_TYPE", 1 if net.TESTNET else 107)


# ---------------------------------------------------------------------------
# P2WPQH Witness v2 Programs, Scripts & Addresses
# ---------------------------------------------------------------------------

def p2wpqh_program(pubkey: bytes, param_set_id: int = PARAM_SET_SLH_DSA_SHA2_128S) -> bytes:
    """Untagged SHA256(param_set_id || pubkey) (D-04 / doc/quantum-address-format-v1.md)."""
    if param_set_id != PARAM_SET_SLH_DSA_SHA2_128S:
        raise ValueError(f"Unsupported PQ parameter set id: 0x{param_set_id:02x}")
    if len(pubkey) != pq_slhdsa.PUBKEY_SIZE:
        raise ValueError(f"SLH-DSA-SHA2-128s pubkey must be {pq_slhdsa.PUBKEY_SIZE} bytes")
    return _sha256(bytes([param_set_id]) + pubkey)


def p2wpqh_script_from_program(program: bytes) -> bytes:
    """Build native witness v2 scriptPubKey: OP_2 <32-byte program>."""
    if len(program) != P2WPQH_PROGRAM_SIZE:
        raise ValueError("P2WPQH program must be 32 bytes")
    return bytes([0x52, 0x20]) + program


def p2wpqh_script(pubkey: bytes, param_set_id: int = PARAM_SET_SLH_DSA_SHA2_128S) -> bytes:
    return p2wpqh_script_from_program(p2wpqh_program(pubkey, param_set_id))


def program_to_p2wpqh(program: bytes, *, net=None) -> str:
    if net is None:
        net = constants.net
    if len(program) != P2WPQH_PROGRAM_SIZE:
        raise ValueError("P2WPQH program must be 32 bytes")
    addr = segwit_addr.encode_segwit_address(net.SEGWIT_HRP, P2WPQH_WITNESS_VERSION, program)
    assert addr is not None
    return addr


def pubkey_to_p2wpqh(pubkey: bytes, param_set_id: int = PARAM_SET_SLH_DSA_SHA2_128S, *, net=None) -> str:
    return program_to_p2wpqh(p2wpqh_program(pubkey, param_set_id), net=net)


def is_p2wpqh_script(script: bytes) -> bool:
    return len(script) == 34 and script[0] == 0x52 and script[1] == 0x20


def extract_p2wpqh_program(script: bytes) -> Optional[bytes]:
    if is_p2wpqh_script(script):
        return script[2:]
    return None


def is_p2wpqh_address(addr: Optional[str], *, net=None) -> bool:
    if not addr:
        return False
    if net is None:
        net = constants.net
    try:
        witver, witprog = segwit_addr.decode_segwit_address(net.SEGWIT_HRP, addr)
    except Exception:
        return False
    return witver == P2WPQH_WITNESS_VERSION and witprog is not None and len(witprog) == P2WPQH_PROGRAM_SIZE


def p2wpqh_economic_dust_sats(feerate_sat_per_kb: int) -> int:
    """Economic dust floor for a P2WPQH output (spending costs ~2,016 vB)."""
    relay_dust = 354  # DUST_LIMIT_UNKNOWN_SEGWIT
    spend_cost = math.ceil(P2WPQH_INPUT_VBYTES_EST * max(feerate_sat_per_kb, 1000) / 1000) + 1
    return max(relay_dust, spend_cost)


# ---------------------------------------------------------------------------
# SignatureHashPQ & P2WPQH Witness Encoding (doc/quantum-p2wpqh-sighash-v1.md)
# ---------------------------------------------------------------------------

def is_valid_pq_hash_type(hash_type: int) -> bool:
    return (0x00 <= hash_type <= 0x03) or (0x81 <= hash_type <= 0x83)


def compute_p2wpqh_sighash(
    *,
    version: int,
    locktime: int,
    vin: Sequence[Tuple[bytes, int, int]],
    vout: Sequence[Tuple[int, bytes]],
    spent_outputs: Sequence[Tuple[int, bytes]],
    in_pos: int,
    hash_type: int,
    param_set_id: int,
    pubkey: bytes,
) -> Optional[bytes]:
    """Compute the 32-byte SignatureHashPQ digest, or None if undefined.

    Arguments:
      vin: sequence of (txid_internal_le_32B, vout_index, nSequence)
      vout: sequence of (amount_sats, scriptpubkey_bytes)
      spent_outputs: sequence of (amount_sats, scriptpubkey_bytes) for EVERY input
      in_pos: input index being signed
      hash_type: BIP-341 hash type (0x00, 0x01..0x03, 0x81..0x83)
      param_set_id: 0x01 (SLH-DSA-SHA2-128s)
      pubkey: 32-byte SLH-DSA public key
    """
    if not is_valid_pq_hash_type(hash_type):
        return None
    if in_pos < 0 or in_pos >= len(vin) or len(spent_outputs) != len(vin):
        return None
    if param_set_id != PARAM_SET_SLH_DSA_SHA2_128S or len(pubkey) != pq_slhdsa.PUBKEY_SIZE:
        return None

    output_type = PQ_SIGHASH_ALL if hash_type == PQ_SIGHASH_DEFAULT else (hash_type & 0x03)
    anyonecanpay = (hash_type & PQ_SIGHASH_ANYONECANPAY) != 0

    msg = bytearray()
    msg += bytes([0x00, hash_type])  # epoch = 0x00, hash_type
    msg += struct.pack("<I", version & 0xffffffff)
    msg += struct.pack("<I", locktime & 0xffffffff)

    if not anyonecanpay:
        msg += _sha256(b"".join(txid_le + struct.pack("<I", vidx) for txid_le, vidx, _ in vin))
        msg += _sha256(b"".join(struct.pack("<q", amt) for amt, _ in spent_outputs))
        msg += _sha256(b"".join(_ser_script(spk) for _, spk in spent_outputs))
        msg += _sha256(b"".join(struct.pack("<I", seq & 0xffffffff) for _, _, seq in vin))

    if output_type == PQ_SIGHASH_ALL:
        msg += _sha256(b"".join(_ser_txout(amt, spk) for amt, spk in vout))

    msg.append(0x00)  # spend_type: 0x00 (no annex)

    if anyonecanpay:
        txid_le, vidx, seq = vin[in_pos]
        s_amt, s_spk = spent_outputs[in_pos]
        msg += txid_le + struct.pack("<I", vidx)
        msg += _ser_txout(s_amt, s_spk)
        msg += struct.pack("<I", seq & 0xffffffff)
    else:
        msg += struct.pack("<I", in_pos)

    if output_type == PQ_SIGHASH_SINGLE:
        if in_pos >= len(vout):
            return None
        o_amt, o_spk = vout[in_pos]
        msg += _sha256(_ser_txout(o_amt, o_spk))

    msg.append(param_set_id)
    msg += pubkey
    return tagged_hash(P2WPQH_SIGHASH_TAG, bytes(msg))


def encode_p2wpqh_sig_payload(
    raw_sig_payload: bytes,
    hash_type: int = PQ_SIGHASH_DEFAULT,
) -> bytes:
    """Attach optional trailing hash_type byte per doc/quantum-p2wpqh-sighash-v1.md.

    SIGHASH_DEFAULT (0x00) MUST omit the trailing byte (length 7,857 B).
    All other valid hash types append 1 trailing byte (length 7,858 B).
    """
    if not is_valid_pq_hash_type(hash_type):
        raise ValueError(f"Invalid P2WPQH hash type: 0x{hash_type:02x}")
    if len(raw_sig_payload) != P2WPQH_SIG_PAYLOAD_DEFAULT_LEN:
        raise ValueError(f"Expected {P2WPQH_SIG_PAYLOAD_DEFAULT_LEN}-byte sig payload")
    if hash_type == PQ_SIGHASH_DEFAULT:
        return raw_sig_payload
    return raw_sig_payload + bytes([hash_type])


def build_p2wpqh_witness_items(
    sig_payload_with_hashtype: bytes,
    pubkey: bytes,
    param_set_id: int = PARAM_SET_SLH_DSA_SHA2_128S,
) -> List[bytes]:
    """Return canonical 3-item P2WPQH witness stack: [sig_payload, param_id, pubkey]."""
    if param_set_id != PARAM_SET_SLH_DSA_SHA2_128S:
        raise ValueError(f"Unsupported PQ parameter set id: 0x{param_set_id:02x}")
    if len(pubkey) != pq_slhdsa.PUBKEY_SIZE:
        raise ValueError(f"Invalid PQ pubkey size: {len(pubkey)}")
    if len(sig_payload_with_hashtype) not in (P2WPQH_SIG_PAYLOAD_DEFAULT_LEN, P2WPQH_SIG_PAYLOAD_EXPLICIT_LEN):
        raise ValueError(f"Invalid PQ sig payload size: {len(sig_payload_with_hashtype)}")
    if sig_payload_with_hashtype[0] != param_set_id:
        raise ValueError("sig payload parameter set byte mismatch")
    if len(sig_payload_with_hashtype) == P2WPQH_SIG_PAYLOAD_EXPLICIT_LEN:
        ht = sig_payload_with_hashtype[-1]
        if ht == PQ_SIGHASH_DEFAULT or not is_valid_pq_hash_type(ht):
            raise ValueError(f"Invalid explicit P2WPQH hash type byte: 0x{ht:02x}")
    return [sig_payload_with_hashtype, bytes([param_set_id]), pubkey]


# ---------------------------------------------------------------------------
# Emergency Rescue Commitment Helper (MRC v1, WO-015)
# ---------------------------------------------------------------------------

def compute_rescue_aid(secret_type: int, secret: bytes) -> bytes:
    """AID = TaggedHash("Marscoin/Rescue/aid", secret_type || secret)."""
    if secret_type not in (RESCUE_SECRET_KEY, RESCUE_SECRET_BIP32_NODE, RESCUE_SECRET_BIP32_SEED):
        raise ValueError(f"Invalid rescue secret_type: 0x{secret_type:02x}")
    if not secret:
        raise ValueError("Rescue secret must not be empty")
    return tagged_hash(RESCUE_AID_TAG, bytes([secret_type]) + secret)


def compute_rescue_sdp(secret_type: int, secret: bytes, reveal_set_root: bytes) -> bytes:
    """SDP = TaggedHash("Marscoin/Rescue/sdp", secret_type || secret || reveal_set_root)."""
    if len(reveal_set_root) != 32:
        raise ValueError("reveal_set_root must be 32 bytes")
    return tagged_hash(RESCUE_SDP_TAG, bytes([secret_type]) + secret + reveal_set_root)


def build_rescue_commitment_script(aid: bytes, sdp: bytes, root: bytes) -> bytes:
    """Canonical 103-byte MRC v1 OP_RETURN script: OP_RETURN OP_PUSHDATA1 0x64 ("MRC\\x01" || AID || SDP || R)."""
    if len(aid) != 32 or len(sdp) != 32 or len(root) != 32:
        raise ValueError("AID, SDP, and reveal_set_root must each be 32 bytes")
    payload = RESCUE_COMMIT_MAGIC + aid + sdp + root
    assert len(payload) == 100
    return bytes([0x6a, 0x4c, 100]) + payload
