"""
Cross-chain HTLC primitives for BTC <-> MARS atomic swaps.

Adapted from submarine_swaps.py. The HTLC script is:

  OP_IF
    OP_HASH160 <hash160(preimage)> OP_EQUALVERIFY
    <recipient_pubkey> OP_CHECKSIG
  OP_ELSE
    <locktime> OP_CHECKLOCKTIMEVERIFY OP_DROP
    <sender_pubkey> OP_CHECKSIG
  OP_ENDIF

Claim path: recipient provides preimage + signature (OP_TRUE on stack for OP_IF)
Refund path: sender provides signature after locktime (OP_FALSE on stack for OP_IF)
"""

import os
from typing import Optional, Tuple
from enum import Enum

from .crypto import sha256, hash_160
from .ecc import ECPrivkey
from .bitcoin import (
    opcodes, construct_script, construct_witness,
    script_to_p2wsh, push_script, p2wsh_nested_script,
    is_segwit_address, add_number_to_script,
)
from . import segwit_addr
from .transaction import (
    PartialTxInput, PartialTxOutput, PartialTransaction,
    TxOutpoint, script_GetOp, match_script_against_template,
    OPPushDataGeneric, OPPushDataPubkey,
)
from .util import bfh, bh2u
from .logging import get_logger

_logger = get_logger(__name__)

# Timelock constants
#
# Safety rule: the party that funds LAST refunds FIRST.
# - Taker funds BTC second  -> BTC locktime must be LOWER
# - Maker funds MARS first  -> MARS locktime must be HIGHER
#
# The taker's recovery window stays short (4 hours) so a stalled swap
# feels tolerable rather than catastrophic.
#
# Marscoin blocks come in bursts. Measured on mainnet on 2026-11-10,
# the fastest 234-block stretch of the previous 5000 blocks took about
# 3.96 hours (the long-run average is on target). A 234-block MARS lock
# could therefore open before the 4-hour BTC refund. Makers now lock
# for 480 blocks (~16 hours at target, ~8 hours in such a burst).
#
# Step 1 of 2: only what makers CREATE changes. Takers still accept
# offers from older makers that lock for MARS_TIMELOCK_BLOCKS; the
# taker-side minimum (plugins/atomic_swap/safety.py) is tightened in a
# later release, once makers have upgraded.
BTC_TIMELOCK_BLOCKS = 24            # ~4 hours at 10 min/block
MARS_TIMELOCK_BLOCKS = 234          # ~8 hours at 123 sec/block: older makers' lock
MARS_MAKER_TIMELOCK_BLOCKS = 480    # ~16 hours at 123 sec/block: what we lock as maker

# A witness stack item handed to a script may be at most 520 bytes
# (MAX_SCRIPT_ELEMENT_SIZE on both chains). The lock script does not check
# the secret's size (it has no OP_SIZE 32 OP_EQUALVERIFY), so any item up to
# this size whose hash160 is the swap hash opens it. Our makers always use
# 32 bytes, but a buyer must accept whatever opened the seller's lock.
MAX_SECRET_BYTES = 520

# Bitcoin bech32 HRPs
BTC_SEGWIT_HRP = "bc"
BTC_TESTNET_HRP = "tb"


class Chain(Enum):
    MARS = "mars"
    BTC = "btc"


# Script template for verification (matches submarine_swaps.py pattern)
HTLC_SCRIPT_TEMPLATE = [
    opcodes.OP_IF,
    opcodes.OP_HASH160,
    OPPushDataGeneric(lambda x: x == 20),   # hash160 = 20 bytes
    opcodes.OP_EQUALVERIFY,
    OPPushDataPubkey,                        # recipient pubkey
    opcodes.OP_CHECKSIG,
    opcodes.OP_ELSE,
    OPPushDataGeneric(None),                 # locktime
    opcodes.OP_CHECKLOCKTIMEVERIFY,
    opcodes.OP_DROP,
    OPPushDataPubkey,                        # sender pubkey
    opcodes.OP_CHECKSIG,
    opcodes.OP_ENDIF,
]


def generate_preimage() -> Tuple[bytes, bytes]:
    """Generate a random 32-byte preimage and its hash160.

    Returns:
        (preimage, hash160_of_preimage)
    """
    preimage = os.urandom(32)
    h = hash_160(preimage)
    return preimage, h


def generate_keypair() -> Tuple[bytes, bytes]:
    """Generate an ephemeral keypair for HTLC use.

    Returns:
        (privkey_32bytes, compressed_pubkey_33bytes)
    """
    secret = os.urandom(32)
    privkey = ECPrivkey(secret)
    return privkey.get_secret_bytes(), privkey.get_public_key_bytes(compressed=True)


def create_htlc_script(
    payment_hash160: bytes,
    recipient_pubkey: bytes,
    sender_pubkey: bytes,
    locktime: int,
) -> bytes:
    """Build the HTLC witness script.

    Args:
        payment_hash160: RIPEMD160(SHA256(preimage)), 20 bytes
        recipient_pubkey: compressed pubkey who can claim with preimage
        sender_pubkey: compressed pubkey who can refund after locktime
        locktime: absolute block height for CLTV refund

    Returns:
        Script as bytes
    """
    assert len(payment_hash160) == 20, f"hash160 must be 20 bytes, got {len(payment_hash160)}"
    assert len(recipient_pubkey) == 33, f"recipient pubkey must be 33 bytes"
    assert len(sender_pubkey) == 33, f"sender pubkey must be 33 bytes"

    script_hex = construct_script([
        opcodes.OP_IF,
        opcodes.OP_HASH160,
        payment_hash160,
        opcodes.OP_EQUALVERIFY,
        recipient_pubkey,
        opcodes.OP_CHECKSIG,
        opcodes.OP_ELSE,
        locktime,
        opcodes.OP_CHECKLOCKTIMEVERIFY,
        opcodes.OP_DROP,
        sender_pubkey,
        opcodes.OP_CHECKSIG,
        opcodes.OP_ENDIF,
    ])
    return bfh(script_hex)


def htlc_to_p2wsh_address(witness_script: bytes, chain: Chain,
                           testnet: bool = False) -> str:
    """Convert HTLC witness script to a P2WSH address.

    Args:
        witness_script: the HTLC script bytes
        chain: which blockchain (MARS or BTC)
        testnet: use testnet HRP

    Returns:
        bech32 P2WSH address string
    """
    script_hash = sha256(witness_script)
    if chain == Chain.MARS:
        from . import constants
        return segwit_addr.encode_segwit_address(
            constants.net.SEGWIT_HRP, 0, script_hash)
    elif chain == Chain.BTC:
        hrp = BTC_TESTNET_HRP if testnet else BTC_SEGWIT_HRP
        return segwit_addr.encode_segwit_address(hrp, 0, script_hash)
    raise ValueError(f"Unknown chain: {chain}")


def verify_htlc_script(
    script: bytes,
    expected_hash160: bytes,
    expected_recipient_pubkey: bytes,
    expected_sender_pubkey: bytes,
    expected_locktime: int,
) -> bool:
    """Verify an HTLC script matches expected parameters.

    Returns True if valid, raises Exception if not.
    """
    if not match_script_against_template(script, HTLC_SCRIPT_TEMPLATE):
        raise Exception("Script does not match HTLC template")

    parsed = list(script_GetOp(script))
    # parsed[0] = OP_IF
    # parsed[1] = OP_HASH160
    # parsed[2] = (opcode, hash160_data)
    # parsed[3] = OP_EQUALVERIFY
    # parsed[4] = (opcode, recipient_pubkey)
    # parsed[5] = OP_CHECKSIG
    # parsed[6] = OP_ELSE
    # parsed[7] = (opcode, locktime_data)
    # parsed[8] = OP_CHECKLOCKTIMEVERIFY
    # parsed[9] = OP_DROP
    # parsed[10] = (opcode, sender_pubkey)
    # parsed[11] = OP_CHECKSIG
    # parsed[12] = OP_ENDIF

    script_hash = parsed[2][1]
    script_recipient = parsed[4][1]
    script_sender = parsed[10][1]

    if script_hash != expected_hash160:
        raise Exception(f"Hash mismatch: got {script_hash.hex()}, expected {expected_hash160.hex()}")
    if script_recipient != expected_recipient_pubkey:
        raise Exception("Recipient pubkey mismatch")
    if script_sender != expected_sender_pubkey:
        raise Exception("Sender pubkey mismatch")
    # Locktime is encoded as script number
    # For simplicity, reconstruct the expected script and compare
    expected_script = create_htlc_script(
        expected_hash160, expected_recipient_pubkey,
        expected_sender_pubkey, expected_locktime)
    if script != expected_script:
        raise Exception("Script does not match expected (locktime may differ)")

    return True


def htlc_payment_hash160(witness_script: bytes) -> Optional[bytes]:
    """The 20-byte swap hash inside an HTLC script, or None if the script
    does not match the HTLC template."""
    try:
        if not match_script_against_template(witness_script, HTLC_SCRIPT_TEMPLATE):
            return None
        return list(script_GetOp(witness_script))[2][1]
    except Exception:
        return None


def opens_hash(secret, payment_hash160: bytes) -> bool:
    """True if ``secret`` is a witness item that opens a lock on ``payment_hash160``."""
    return (isinstance(secret, (bytes, bytearray))
            and len(secret) <= MAX_SECRET_BYTES
            and hash_160(bytes(secret)) == payment_hash160)


def create_funding_tx(
    wallet,
    htlc_address: str,
    amount_sat: int,
    fee=None,
    password=None,
) -> PartialTransaction:
    """Create a transaction that funds an HTLC address.

    Args:
        wallet: Electrum wallet instance
        htlc_address: P2WSH address of the HTLC
        amount_sat: amount to lock in satoshis
        fee: fee rate or None for auto (minimum 100000 sat / 0.001 MARS)
        password: wallet password for signing

    Returns:
        Signed PartialTransaction ready to broadcast
    """
    MIN_FEE = 100000  # 0.001 MARS — ensures miners include promptly
    output = PartialTxOutput.from_address_and_value(htlc_address, amount_sat)
    coins = wallet.get_spendable_coins(domain=None)
    tx = wallet.make_unsigned_transaction(
        coins=coins,
        outputs=[output],
        fee=fee,
    )
    # Ensure fee is at least MIN_FEE — Electrum's auto-fee can be too low
    # on low-traffic chains like Marscoin
    if fee is None and tx.get_fee() < MIN_FEE:
        tx = wallet.make_unsigned_transaction(
            coins=coins,
            outputs=[output],
            fee=MIN_FEE,
        )
    wallet.sign_transaction(tx, password)
    return tx


def create_claim_tx(
    funding_txid: str,
    funding_vout: int,
    funding_amount_sat: int,
    witness_script: bytes,
    preimage: bytes,
    claim_privkey: bytes,
    destination_address: str,
    fee_sat: int = 100000,
    destination_is_btc: bool = False,
) -> PartialTransaction:
    """Create a transaction that claims an HTLC by revealing the preimage.

    This is the "happy path" — the recipient reveals the preimage to claim funds.

    Args:
        funding_txid: txid of the HTLC funding transaction
        funding_vout: output index in funding tx
        funding_amount_sat: amount locked in the HTLC
        witness_script: the HTLC script bytes
        preimage: the secret whose hash160 is the hash in the script; 32
            bytes from our makers, but any size up to MAX_SECRET_BYTES opens it
        claim_privkey: private key of the recipient (matching recipient_pubkey in script)
        destination_address: where to send the claimed funds
        fee_sat: transaction fee in satoshis
        destination_is_btc: if True, treat destination as a real Bitcoin
            address (bypasses Electrum's Marscoin-aware address validator).
            Required when the maker claims BTC to their own bc1/1/3 address.

    Returns:
        Signed transaction ready to broadcast

    Raises:
        ValueError if ``preimage`` does not open ``witness_script``.
    """
    script_hash = htlc_payment_hash160(witness_script)
    if script_hash is None or not opens_hash(preimage, script_hash):
        raise ValueError("the secret does not open this lock")

    # Create input pointing to the HTLC output
    prevout = TxOutpoint(txid=bfh(funding_txid), out_idx=funding_vout)
    txin = PartialTxInput(prevout=prevout)
    txin._trusted_value_sats = funding_amount_sat
    txin.script_type = 'p2wsh'
    txin.script_sig = b''
    txin.witness_script = witness_script
    txin.num_sig = 1

    # Create output
    claim_amount = funding_amount_sat - fee_sat
    if destination_is_btc:
        # Bypass the Marscoin-aware validator: build scriptPubKey manually.
        script_bytes = btc_address_to_scriptpubkey(destination_address)
        from .transaction import TxOutput
        raw_txout = TxOutput(scriptpubkey=script_bytes, value=claim_amount)
        txout = PartialTxOutput.from_txout(raw_txout)
    else:
        txout = PartialTxOutput.from_address_and_value(destination_address, claim_amount)

    # Build transaction (version 2 for CLTV compatibility)
    tx = PartialTransaction.from_io([txin], [txout], version=2)

    # Sign: witness stack = [signature, preimage, OP_TRUE, witness_script]
    # OP_TRUE (0x01) selects the OP_IF branch (claim path)
    sig = bytes.fromhex(tx.sign_txin(0, claim_privkey))
    witness = construct_witness([sig, preimage, b'\x01', witness_script])
    txin.witness = bytes.fromhex(witness)

    return tx


def btc_address_to_scriptpubkey(address: str) -> bytes:
    """Convert a Bitcoin address (bc1..., 1..., 3...) to its scriptPubKey.

    We can't use Electrum's address_to_script() because it defaults to the
    Marscoin network params. This helper handles bech32 (P2WPKH/P2WSH) and
    legacy base58 (P2PKH/P2SH) manually for the real Bitcoin network.
    """
    from .util import bfh
    addr = address.strip()

    # Bech32 (segwit)
    if addr.lower().startswith('bc1') or addr.lower().startswith('tb1') or addr.lower().startswith('bcrt1'):
        hrp = 'tb' if addr.lower().startswith('tb1') else (
            'bcrt' if addr.lower().startswith('bcrt1') else 'bc')
        witver, witprog = segwit_addr.decode_segwit_address(hrp, addr)
        if witprog is None or witver is None:
            raise ValueError(f"invalid bech32 address: {address}")
        # scriptPubKey for witver=0: OP_0 <push 20 or 32 bytes>
        # For witver=1 (taproot): OP_1 <push 32 bytes>
        if witver == 0:
            op = 0x00
        else:
            # OP_1 through OP_16 are 0x51..0x60
            op = 0x50 + witver
        witprog_bytes = bytes(witprog)
        return bytes([op, len(witprog_bytes)]) + witprog_bytes

    # Legacy base58
    import base64
    # Minimal base58check decoder
    def _b58decode_check(s: str) -> bytes:
        alphabet = b'123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
        n = 0
        for c in s.encode():
            n = n * 58 + alphabet.index(c)
        # Count leading '1's (each represents a leading 0 byte)
        pad = len(s) - len(s.lstrip('1'))
        full = n.to_bytes((n.bit_length() + 7) // 8, 'big')
        data = b'\x00' * pad + full
        # Verify checksum
        from .crypto import sha256
        if sha256(sha256(data[:-4]))[:4] != data[-4:]:
            raise ValueError(f"invalid base58 checksum: {address}")
        return data[:-4]

    try:
        decoded = _b58decode_check(addr)
    except Exception as e:
        raise ValueError(f"invalid bitcoin address {address}: {e}")

    if len(decoded) != 21:
        raise ValueError(f"unexpected base58 payload length: {len(decoded)}")

    version = decoded[0]
    payload = decoded[1:]

    if version == 0x00:  # P2PKH mainnet
        # OP_DUP OP_HASH160 <20 bytes> OP_EQUALVERIFY OP_CHECKSIG
        return b'\x76\xa9\x14' + payload + b'\x88\xac'
    elif version == 0x05:  # P2SH mainnet
        # OP_HASH160 <20 bytes> OP_EQUAL
        return b'\xa9\x14' + payload + b'\x87'
    else:
        raise ValueError(f"unknown BTC address version: {version}")


def create_refund_tx(
    funding_txid: str,
    funding_vout: int,
    funding_amount_sat: int,
    witness_script: bytes,
    refund_privkey: bytes,
    destination_address: str,
    locktime: int,
    fee_sat: int = 100000,
    destination_is_btc: bool = False,
) -> PartialTransaction:
    """Create a transaction that refunds an HTLC after the timelock expires.

    This is the "unhappy path" — the sender reclaims after timeout.

    Args:
        funding_txid: txid of the HTLC funding transaction
        funding_vout: output index in funding tx
        funding_amount_sat: amount locked in the HTLC
        witness_script: the HTLC script bytes
        refund_privkey: private key of the sender (matching sender_pubkey in script)
        destination_address: where to send the refunded funds
        locktime: must match the CLTV locktime in the script
        fee_sat: transaction fee in satoshis
        destination_is_btc: if True, treat destination as a real Bitcoin
            address (uses its own network params, not Marscoin's). Default
            False for backward compatibility with existing MARS-side refunds.

    Returns:
        Signed transaction ready to broadcast (only valid after locktime)
    """
    prevout = TxOutpoint(txid=bfh(funding_txid), out_idx=funding_vout)
    txin = PartialTxInput(prevout=prevout)
    txin._trusted_value_sats = funding_amount_sat
    txin.script_type = 'p2wsh'
    txin.script_sig = b''
    txin.witness_script = witness_script
    txin.num_sig = 1
    txin.nsequence = 0xfffffffe  # required for CLTV

    refund_amount = funding_amount_sat - fee_sat

    if destination_is_btc:
        # Bypass Electrum's Marscoin-aware validator and build the
        # scriptPubKey manually for real Bitcoin addresses.
        script_bytes = btc_address_to_scriptpubkey(destination_address)
        from .transaction import TxOutput
        raw_txout = TxOutput(scriptpubkey=script_bytes, value=refund_amount)
        txout = PartialTxOutput.from_txout(raw_txout)
    else:
        txout = PartialTxOutput.from_address_and_value(destination_address, refund_amount)

    # Locktime must be set for CLTV to pass
    tx = PartialTransaction.from_io([txin], [txout], version=2, locktime=locktime)

    # Sign: witness stack = [signature, OP_FALSE, witness_script]
    # OP_FALSE (empty bytes) selects the OP_ELSE branch (refund path)
    sig = bytes.fromhex(tx.sign_txin(0, refund_privkey))
    witness = construct_witness([sig, b'', witness_script])
    txin.witness = bytes.fromhex(witness)

    return tx


def extract_preimage_from_witness(tx_hex: str,
                                  payment_hash160=None) -> Optional[bytes]:
    """Extract the preimage from a claim transaction's witness data.

    When the recipient claims the HTLC, they reveal the preimage in the
    witness stack. This function extracts it so the other party can use
    it to claim their side of the swap.

    Any witness item of up to MAX_SECRET_BYTES whose hash160 is the swap
    hash counts, whatever its size or position: the lock script does not
    check the size, so neither may we.

    Args:
        tx_hex: raw transaction hex
        payment_hash160: the swap hash (bytes or hex). If omitted, the hash
            is read from the HTLC script at the end of each witness.

    Returns:
        preimage bytes if found, None otherwise
    """
    from .transaction import Transaction
    if isinstance(payment_hash160, str):
        payment_hash160 = bfh(payment_hash160)
    tx = Transaction(tx_hex)
    for txin in tx.inputs():
        # The witness for a claim tx is: [sig, preimage, OP_TRUE, witness_script]
        witness_bytes = txin.witness
        if not witness_bytes:
            continue
        try:
            items = _parse_witness(witness_bytes)
        except Exception:
            continue
        expected = payment_hash160
        if expected is None and items:
            expected = htlc_payment_hash160(items[-1])
        if not expected:
            continue
        for item in items:
            if opens_hash(item, expected):
                return bytes(item)
    return None


def _parse_witness(witness_bytes: bytes) -> list:
    """Parse a serialized witness into its component items."""
    items = []
    pos = 0
    if pos >= len(witness_bytes):
        return items
    num_items = witness_bytes[pos]
    pos += 1
    for _ in range(num_items):
        if pos >= len(witness_bytes):
            break
        length = witness_bytes[pos]
        pos += 1
        if length == 0xfd:
            length = int.from_bytes(witness_bytes[pos:pos+2], 'little')
            pos += 2
        elif length == 0xfe:
            length = int.from_bytes(witness_bytes[pos:pos+4], 'little')
            pos += 4
        item = witness_bytes[pos:pos+length]
        items.append(item)
        pos += length
    return items
