# Copyright (c) 2026 The Marscoin Core developers
# Distributed under the MIT software license, see the accompanying
# file LICENCE or http://www.opensource.org/licenses/mit-license.php.
"""Post-Quantum HD wallet key management, UTXO exposure analysis, and one-click
batched legacy-to-P2WPQH migration for Electrum-Mars (WO-028 / D-12).

Design invariants:
  - PQ HD v1 keys derive from the wallet's existing BIP39 or Electrum seed
    using coin type 107' (mainnet) / 1' (testnets/marsqnet) and HMAC root
    "Marscoin PQ seed", producing byte-identical mars1z.../mqt1z... addresses
    to Marscoin Core (src/test/data/pq_hd_vectors.json).
  - ZERO PQ private keys are persisted to wallet.db; only public metadata
    (address -> {pubkey, change, index, coin_type, account, param_set}) and
    public node ID (mpqid1...) are stored. Private SLH-DSA keys are derived
    on-the-fly from the wallet seed when unlocking to generate or sign.
  - Batches are auto-sized under MAX_STANDARD_TX_WEIGHT (400,000 WU),
    prioritize exposed reused addresses first, skip uneconomical dust inputs,
    and allocate a fresh mars1z.../mqt1z... destination address per batch.
  - Fails closed before H_pq activates on the active chain.
"""

from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Sequence, Set, Tuple

from . import bitcoin, constants, keystore, mnemonic, pq, pq_slhdsa
from .bitcoin import bfh
from .crypto import pw_decode, pw_encode
from .i18n import _
from .transaction import PartialTransaction, PartialTxInput, PartialTxOutput
from .util import UserFacingException


# Conservative base overhead for 1 P2WPQH output (43B * 4 = 172 WU) + tx framing/varints.
BASE_MIGRATION_OVERHEAD_WU = 512
DEFAULT_PQ_GAP_LIMIT = 5
MAX_MIGRATION_FEE_RATE_SAT_VB = 100_000  # 1 MARS/kvB sanity ceiling


class UtxoExposure:
    PQ = "pq"
    LEGACY_EXPOSED = "legacy_exposed"
    LEGACY_HASHED = "legacy_hashed"
    OTHER = "other"


@dataclass
class MigrationBatch:
    index: int
    exposure_class: str  # "exposed", "hashed", or "mixed"
    inputs: List[PartialTxInput]
    input_value_sats: int
    estimated_weight: int
    estimated_fee_sats: int
    output_value_sats: int
    destination: Optional[str] = None
    tx: Optional[PartialTransaction] = None
    txid: Optional[str] = None


@dataclass
class MigrationPlan:
    dry_run: bool
    mode: str
    feerate_sat_vb: float
    max_tx_weight: int
    batches: List[MigrationBatch] = field(default_factory=list)
    skipped_dust_inputs: int = 0
    total_inputs: int = 0
    total_input_value_sats: int = 0
    total_fee_sats: int = 0
    total_output_value_sats: int = 0

    def to_dict(self) -> dict:
        return {
            "dry_run": self.dry_run,
            "mode": self.mode,
            "fee_rate_sat_vb": self.feerate_sat_vb,
            "max_tx_weight": self.max_tx_weight,
            "tx_count": len(self.batches),
            "skipped_dust_inputs": self.skipped_dust_inputs,
            "total_inputs": self.total_inputs,
            "total_input_value_sats": self.total_input_value_sats,
            "total_fee_sats": self.total_fee_sats,
            "total_output_value_sats": self.total_output_value_sats,
            "batches": [
                {
                    "index": b.index,
                    "class": b.exposure_class,
                    "input_count": len(b.inputs),
                    "input_value_sats": b.input_value_sats,
                    "weight": b.estimated_weight,
                    "fee_sats": b.estimated_fee_sats,
                    "output_value_sats": b.output_value_sats,
                    "destination": b.destination,
                    "txid": b.txid,
                }
                for b in self.batches
            ],
        }


# ---------------------------------------------------------------------------
# Seed Extraction & PQ HD Address Derivation
# ---------------------------------------------------------------------------

def _extract_wallet_seed_bytes(wallet, password: Optional[str]) -> bytes:
    """Derive the canonical 64-byte master seed bytes from an HD wallet's keystore.

    For BIP39 wallets with stored mnemonic, uses standard PBKDF2-HMAC-SHA512
    ("mnemonic" + passphrase), matching Marscoin Core's pq_hd_vectors.json byte-for-byte.
    For native Electrum seed wallets, uses Mnemonic.mnemonic_to_seed().
    For xprv-only wallets (e.g. BIP39 restored without keeping mnemonic), falls back
    deterministically to HMAC-SHA512(key="Marscoin PQ xprv", data=xprv_key||chaincode).
    """
    ks = getattr(wallet, "keystore", None)
    if ks is None:
        raise UserFacingException(
            _("This wallet has no keystore; post-quantum HD derivation requires a deterministic wallet.")
        )
    if hasattr(ks, "has_seed") and ks.has_seed():
        seed_phrase = ks.get_seed(password)
        passphrase = ks.get_passphrase(password) if hasattr(ks, "get_passphrase") else ""
        stype = ks.get_seed_type() if hasattr(ks, "get_seed_type") else None
        if stype == "bip39":
            return keystore.bip39_to_seed(seed_phrase, passphrase)
        return mnemonic.Mnemonic.mnemonic_to_seed(seed_phrase, passphrase)
    if hasattr(ks, "get_master_private_key") and getattr(ks, "xprv", None):
        from .bip32 import BIP32Node
        import hashlib, hmac
        xprv_str = ks.get_master_private_key(password)
        node = BIP32Node.from_xkey(xprv_str)
        return hmac.new(b"Marscoin PQ xprv", node.eckey.get_secret_bytes() + node.chaincode, hashlib.sha512).digest()
    raise UserFacingException(
        _("This wallet does not contain a seed or master private key; post-quantum HD derivation requires a signing HD wallet.")
    )


def _derive_pq_root_node(wallet, password: Optional[str]) -> pq.PQHDNode:
    enc_node = wallet.db.get("pq_root_node_enc")
    if enc_node:
        pw_ver = getattr(wallet.keystore, "pw_hash_version", 1)
        decoded = pw_decode(enc_node, password, version=pw_ver)
        return pq.PQHDNode.decode(decoded)
    seed_bytes = _extract_wallet_seed_bytes(wallet, password)
    return pq.PQHDNode.from_seed(seed_bytes)


def set_pq_root_from_bip39(
    wallet,
    mnemonic_phrase: str,
    passphrase: str = "",
    password: Optional[str] = None,
) -> str:
    """Persist an encrypted PQ HD v1 root (mpqprv1...) from a BIP39 mnemonic for xprv-only wallets."""
    seed_bytes = keystore.bip39_to_seed(mnemonic_phrase, passphrase)
    root = pq.PQHDNode.from_seed(seed_bytes)
    pw_ver = getattr(wallet.keystore, "pw_hash_version", 1)
    wallet.db.put("pq_root_node_enc", pw_encode(root.encode(), password, version=pw_ver))
    wallet.db.put("pq_node_id", root.encode_node_id())
    wallet.save_db()
    return root.encode_node_id()


def _pq_account_coin_type(net=None) -> int:
    return pq.pq_coin_type_for_net(net)


def ensure_pq_node_initialized(
    wallet,
    password: Optional[str],
    *,
    num_receive: int = 1,
    num_change: int = 1,
    account: int = 0,
    net=None,
) -> str:
    """Ensure wallet has its PQ HD node ID and at least `num_receive` / `num_change` PQ addresses."""
    if not wallet.is_pq_active():
        raise UserFacingException(
            _("Post-quantum addresses are disabled until witness v2 (H_pq) activates on this chain.")
        )
    if not pq_slhdsa.is_available():
        raise UserFacingException(
            _("Native SLH-DSA library (libslhdsa) is not installed; run contrib/make_libslhdsa.sh.")
        )
    root = _derive_pq_root_node(wallet, password)
    wallet.db.put("pq_node_id", root.encode_node_id())

    coin_type = _pq_account_coin_type(net)
    pq_map = wallet.db.get_dict("pq_addresses")

    def _ensure_chain(is_change: bool, target_count: int) -> None:
        existing_indices = {
            int(meta["index"])
            for meta in pq_map.values()
            if int(meta.get("change", 0)) == (1 if is_change else 0)
            and int(meta.get("coin_type", coin_type)) == coin_type
            and int(meta.get("account", 0)) == account
        }
        for idx in range(target_count):
            if idx in existing_indices:
                continue
            path = pq.pq_key_path(coin_type, account, is_change, idx)
            leaf = root.derive_path(path)
            pk, _sk = leaf.derive_keypair()
            addr = pq.pubkey_to_p2wpqh(pk, net=net)
            pq_map[addr] = {
                "pubkey": pk.hex(),
                "change": 1 if is_change else 0,
                "index": idx,
                "coin_type": coin_type,
                "account": account,
                "param_set": pq.PARAM_SET_SLH_DSA_SHA2_128S,
            }
            wallet.adb.add_address(addr)

    _ensure_chain(False, num_receive)
    _ensure_chain(True, num_change)
    wallet.save_db()
    return root.encode_node_id()


def get_new_pq_address(
    wallet,
    password: Optional[str],
    *,
    for_change: bool = False,
    account: int = 0,
    net=None,
) -> Dict[str, object]:
    """Derive and register the next fresh P2WPQH (mars1z.../mqt1z...) address."""
    if not wallet.is_pq_active():
        raise UserFacingException(
            _("Post-quantum addresses are disabled until witness v2 (H_pq) activates on this chain.")
        )
    if not pq_slhdsa.is_available():
        raise UserFacingException(
            _("Native SLH-DSA library (libslhdsa) is not installed; run contrib/make_libslhdsa.sh.")
        )
    root = _derive_pq_root_node(wallet, password)
    wallet.db.put("pq_node_id", root.encode_node_id())

    coin_type = _pq_account_coin_type(net)
    pq_map = wallet.db.get_dict("pq_addresses")
    change_int = 1 if for_change else 0
    used_indices = [
        int(meta["index"])
        for meta in pq_map.values()
        if int(meta.get("change", 0)) == change_int
        and int(meta.get("coin_type", coin_type)) == coin_type
        and int(meta.get("account", 0)) == account
    ]
    next_idx = (max(used_indices) + 1) if used_indices else 0

    path = pq.pq_key_path(coin_type, account, for_change, next_idx)
    leaf = root.derive_path(path)
    pk, _sk = leaf.derive_keypair()
    prog = pq.p2wpqh_program(pk)
    addr = pq.program_to_p2wpqh(prog, net=net)
    pq_map[addr] = {
        "pubkey": pk.hex(),
        "change": change_int,
        "index": next_idx,
        "coin_type": coin_type,
        "account": account,
        "param_set": pq.PARAM_SET_SLH_DSA_SHA2_128S,
    }
    wallet.adb.add_address(addr)
    wallet.save_db()
    return {
        "address": addr,
        "pubkey": pk.hex(),
        "program": prog.hex(),
        "path": f"m/{coin_type}h/{account}h/{change_int}h/{next_idx}h",
        "param_set": pq.PARAM_SET_SLH_DSA_SHA2_128S,
        "node_id": root.encode_node_id(),
    }


def get_unused_pq_change_address(wallet, *, net=None) -> Optional[str]:
    """Return an existing unused PQ change address if one is already derived."""
    coin_type = _pq_account_coin_type(net)
    pq_map = wallet.db.get_dict("pq_addresses")
    candidates = sorted(
        (
            (int(meta["index"]), addr)
            for addr, meta in pq_map.items()
            if int(meta.get("change", 0)) == 1
            and int(meta.get("coin_type", coin_type)) == coin_type
        ),
        key=lambda item: item[0],
    )
    for _idx, addr in candidates:
        if not wallet.adb.is_used(addr):
            return addr
    return candidates[-1][1] if candidates else None


def sign_pq_inputs(wallet, tx: PartialTransaction, password: Optional[str]) -> int:
    """Derive PQ private keys on-the-fly and sign all wallet-owned P2WPQH inputs on `tx`."""
    if not wallet.is_pq_active():
        raise UserFacingException(
            _("Post-quantum signing is disabled until witness v2 (H_pq) activates on this chain.")
        )
    pq_map = wallet.db.get_dict("pq_addresses")
    needed: Dict[str, dict] = {}
    for txin in tx.inputs():
        if txin.is_complete():
            continue
        addr = txin.address
        if addr and addr in pq_map:
            meta = pq_map[addr]
            txin.script_type = "p2wpqh"
            txin.num_sig = 1
            txin.pubkeys = [bfh(meta["pubkey"])]
            needed[meta["pubkey"]] = meta

    if not needed:
        return 0

    root = _derive_pq_root_node(wallet, password)
    keypairs: Dict[str, Tuple[bytes, bool]] = {}
    for pk_hex, meta in needed.items():
        path = pq.pq_key_path(
            int(meta["coin_type"]),
            int(meta.get("account", 0)),
            bool(meta.get("change", 0)),
            int(meta["index"]),
        )
        leaf = root.derive_path(path)
        pk, sk = leaf.derive_keypair(int(meta.get("param_set", pq.PARAM_SET_SLH_DSA_SHA2_128S)))
        if pk.hex() != pk_hex:
            raise UserFacingException(_("Derived PQ public key mismatch against wallet metadata"))
        keypairs[pk_hex] = (sk, False)

    tx.sign(keypairs)
    return len(keypairs)


# ---------------------------------------------------------------------------
# Exposure Classification & Status (parity with Marscoin Core WO-017)
# ---------------------------------------------------------------------------

def collect_wallet_spent_addresses(wallet) -> Set[str]:
    """Return addresses from which this wallet has previously broadcast/confirmed a spend.

    Note: this is a local-wallet lower bound on pubkey exposure (same semantics as
    Marscoin Core's exposure_is_lower_bound = true).
    """
    spent: Set[str] = set()
    for tx_hash in wallet.db.list_transactions():
        tx = wallet.db.get_transaction(tx_hash)
        if tx is None:
            continue
        for txin in tx.inputs():
            if txin.is_coinbase_input():
                continue
            addr = wallet.adb.get_txin_address(txin)
            if addr:
                spent.add(addr)
    return spent


def classify_utxo_exposure(
    utxo: PartialTxInput,
    spent_addresses: Set[str],
    *,
    net=None,
) -> str:
    spk = utxo.scriptpubkey
    addr = utxo.address
    if (spk and pq.is_p2wpqh_script(spk)) or pq.is_p2wpqh_address(addr, net=net):
        return UtxoExposure.PQ
    if addr and addr in spent_addresses:
        return UtxoExposure.LEGACY_EXPOSED
    if spk and len(spk) in (35, 67) and spk[-1] == 0xac:  # bare P2PK
        return UtxoExposure.LEGACY_EXPOSED
    return UtxoExposure.LEGACY_HASHED


def get_quantum_migration_status(wallet, *, net=None) -> dict:
    """Return wallet quantum-migration telemetry matching Marscoin Core's status fields."""
    pq_active = wallet.is_pq_active()
    spent_addrs = collect_wallet_spent_addresses(wallet)
    utxos = wallet.get_utxos(nonlocal_only=False, confirmed_funding_only=False)

    pq_sats = pq_cnt = 0
    exp_sats = exp_cnt = 0
    hash_sats = hash_cnt = 0

    for u in utxos:
        if wallet.is_frozen_coin(u):
            continue
        val = u.value_sats() or 0
        cls = classify_utxo_exposure(u, spent_addrs, net=net)
        if cls == UtxoExposure.PQ:
            pq_sats += val
            pq_cnt += 1
        elif cls == UtxoExposure.LEGACY_EXPOSED:
            exp_sats += val
            exp_cnt += 1
        elif cls == UtxoExposure.LEGACY_HASHED:
            hash_sats += val
            hash_cnt += 1

    remaining_legacy = exp_sats + hash_sats
    if not pq_active:
        phase = "inactive"
    elif remaining_legacy == 0:
        phase = "migrated"
    else:
        phase = "active"

    min_rate_sat_kb = wallet.relayfee()
    cur_height = wallet.adb.get_local_height()
    override = wallet.config.get("pq_activation_height")
    if override is not None:
        try:
            pq_height = int(override)
        except (TypeError, ValueError):
            pq_height = 0
        reorg_margin = 0
    else:
        pq_height = constants.net.PQ_ACTIVATION_HEIGHT
        reorg_margin = constants.net.PQ_REORG_MARGIN
    safe_target = (pq_height + reorg_margin) if pq_height > 0 else 0
    blocks_until = max(0, safe_target - (cur_height + 1)) if safe_target > 0 else None
    return {
        "migration_enabled": pq_active,
        "slhdsa_available": pq_slhdsa.is_available(),
        "phase": phase,
        "current_height": cur_height,
        "pq_activation_height": pq_height,
        "pq_reorg_margin": reorg_margin,
        "blocks_until_pq_activation": blocks_until,
        "exposure_is_lower_bound": True,
        "pq_balance_sats": pq_sats,
        "pq_utxo_count": pq_cnt,
        "legacy_exposed_balance_sats": exp_sats,
        "legacy_exposed_utxo_count": exp_cnt,
        "legacy_hashed_balance_sats": hash_sats,
        "legacy_hashed_utxo_count": hash_cnt,
        "remaining_legacy_balance_sats": remaining_legacy,
        "min_fee_rate_sat_vb": min_rate_sat_kb / 1000.0,
        "max_standard_tx_weight": pq.MAX_STANDARD_TX_WEIGHT,
    }


# ---------------------------------------------------------------------------
# One-Click Batched Migration Planner & Executor (<= 400,000 WU, fresh mars1z)
# ---------------------------------------------------------------------------

def _estimate_legacy_input_weight(wallet, coin: PartialTxInput) -> int:
    wallet.add_input_info(coin)
    # Use Transaction.estimated_input_weight assuming SegWit tx (migration outputs are witness v2;
    # legacy inputs have 1 witness byte if any segwit input is present, plus small DER variance margin).
    w = PartialTransaction.estimated_input_weight(coin, is_segwit_tx=True)
    return int(w) + 8


def plan_and_execute_pq_migration(
    wallet,
    password: Optional[str] = None,
    *,
    mode: str = "exposed_first",
    dry_run: bool = True,
    feerate_sat_vb: Optional[float] = None,
    max_tx_weight: int = pq.MAX_STANDARD_TX_WEIGHT,
    on_progress: Optional[Callable[[int, int], None]] = None,
    net=None,
) -> MigrationPlan:
    """Plan (dry_run=True) or sign (dry_run=False) batched legacy-to-P2WPQH sweep transactions.

    Each batch stays strictly <= max_tx_weight (default 400,000 WU), sweeps exposed
    reused addresses first, skips uneconomical dust inputs, and allocates a fresh
    mars1z.../mqt1z... address per batch.
    """
    if mode not in ("exposed_first", "all", "hashed_only"):
        raise UserFacingException(f"Invalid migration mode: {mode!r} (expected exposed_first, all, or hashed_only)")
    if not wallet.is_pq_active():
        raise UserFacingException(
            _("Post-quantum migration is not active on this chain yet (waiting for H_pq).")
        )
    if max_tx_weight < 2000 or max_tx_weight > pq.MAX_STANDARD_TX_WEIGHT:
        raise UserFacingException(
            f"max_tx_weight must be between 2000 and {pq.MAX_STANDARD_TX_WEIGHT} WU"
        )

    min_sat_kb = wallet.relayfee()
    if feerate_sat_vb is not None:
        if feerate_sat_vb <= 0 or feerate_sat_vb > MAX_MIGRATION_FEE_RATE_SAT_VB:
            raise UserFacingException(
                f"fee_rate must be positive and at most {MAX_MIGRATION_FEE_RATE_SAT_VB} sat/vB"
            )
        feerate_sat_kb = int(round(feerate_sat_vb * 1000))
        if feerate_sat_kb < min_sat_kb:
            raise UserFacingException(
                f"fee_rate ({feerate_sat_vb:.2f} sat/vB) is below minimum relay fee ({min_sat_kb / 1000.0:.2f} sat/vB)"
            )
    else:
        cfg_rate = wallet.config.fee_per_kb()
        feerate_sat_kb = max(min_sat_kb, int(cfg_rate) if cfg_rate else min_sat_kb)

    def fee_for_weight(weight_wu: int) -> int:
        vb = (weight_wu + 3) // 4
        return max(1, (vb * feerate_sat_kb + 999) // 1000)

    pq_dust = pq.p2wpqh_economic_dust_sats(min_sat_kb)
    spent_addrs = collect_wallet_spent_addresses(wallet)
    utxos = wallet.get_utxos(nonlocal_only=False, confirmed_funding_only=False)

    exposed_cands: List[Tuple[PartialTxInput, int, bool]] = []
    hashed_cands: List[Tuple[PartialTxInput, int, bool]] = []
    skipped_dust = 0

    for u in utxos:
        if wallet.is_frozen_coin(u):
            continue
        cls = classify_utxo_exposure(u, spent_addrs, net=net)
        if cls not in (UtxoExposure.LEGACY_EXPOSED, UtxoExposure.LEGACY_HASHED):
            continue
        is_exp = (cls == UtxoExposure.LEGACY_EXPOSED)
        if (mode == "exposed_first" and not is_exp) or (mode == "hashed_only" and is_exp):
            continue
        est_w = _estimate_legacy_input_weight(wallet, u)
        val = u.value_sats() or 0
        if val <= fee_for_weight(est_w) or (BASE_MIGRATION_OVERHEAD_WU + est_w > max_tx_weight):
            skipped_dust += 1
            continue
        if is_exp:
            exposed_cands.append((u, est_w, True))
        else:
            hashed_cands.append((u, est_w, False))

    # Largest value first within each priority tier for deterministic batching
    exposed_cands.sort(key=lambda item: (-(item[0].value_sats() or 0), item[0].prevout.to_str()))
    hashed_cands.sort(key=lambda item: (-(item[0].value_sats() or 0), item[0].prevout.to_str()))

    if mode == "exposed_first":
        selected = exposed_cands
    elif mode == "hashed_only":
        selected = hashed_cands
    else:
        selected = exposed_cands + hashed_cands

    raw_batches: List[List[Tuple[PartialTxInput, int, bool]]] = []
    cur: List[Tuple[PartialTxInput, int, bool]] = []
    cur_w = BASE_MIGRATION_OVERHEAD_WU
    for item in selected:
        if cur and cur_w + item[1] > max_tx_weight:
            raw_batches.append(cur)
            cur = []
            cur_w = BASE_MIGRATION_OVERHEAD_WU
        cur.append(item)
        cur_w += item[1]
    if cur:
        raw_batches.append(cur)

    plan = MigrationPlan(
        dry_run=dry_run,
        mode=mode,
        feerate_sat_vb=feerate_sat_kb / 1000.0,
        max_tx_weight=max_tx_weight,
        skipped_dust_inputs=skipped_dust,
    )

    total_batches = len(raw_batches)
    for b_idx, batch_items in enumerate(raw_batches):
        coins = [c for c, _, _ in batch_items]
        est_w = BASE_MIGRATION_OVERHEAD_WU + sum(w for _, w, _ in batch_items)
        total_in = sum(c.value_sats() or 0 for c in coins)
        est_fee = fee_for_weight(est_w)
        if total_in <= est_fee + pq_dust:
            plan.skipped_dust_inputs += len(coins)
            continue

        has_exp = any(e for _, _, e in batch_items)
        has_hash = any(not e for _, _, e in batch_items)
        cls_str = "mixed" if (has_exp and has_hash) else ("exposed" if has_exp else "hashed")

        out_val = total_in - est_fee
        dest_addr: Optional[str] = None
        tx_obj: Optional[PartialTransaction] = None
        txid_str: Optional[str] = None

        if not dry_run:
            # Allocate a brand-new P2WPQH address per batch so batches never reuse a PQ address
            dest_info = get_new_pq_address(wallet, password, for_change=False, net=net)
            dest_addr = str(dest_info["address"])
            # Also ensure at least 1 PQ change address exists for future spends of these coins
            if get_unused_pq_change_address(wallet, net=net) is None:
                get_new_pq_address(wallet, password, for_change=True, net=net)

            txout = PartialTxOutput.from_address_and_value(dest_addr, out_val)
            tx_obj = PartialTransaction.from_io(list(coins), [txout])
            tx_obj.version = 2
            tx_obj.add_info_from_wallet(wallet)
            wallet.sign_transaction(tx_obj, password)
            if not tx_obj.is_complete():
                raise UserFacingException(_("Failed to sign all legacy inputs in migration batch"))
            actual_w = tx_obj.estimated_weight()
            if actual_w > max_tx_weight:
                raise UserFacingException(
                    f"Signed migration batch weight ({actual_w} WU) exceeds limit ({max_tx_weight} WU)"
                )
            est_w = actual_w
            txid_str = tx_obj.txid()

        batch = MigrationBatch(
            index=b_idx,
            exposure_class=cls_str,
            inputs=coins,
            input_value_sats=total_in,
            estimated_weight=est_w,
            estimated_fee_sats=est_fee,
            output_value_sats=out_val,
            destination=dest_addr,
            tx=tx_obj,
            txid=txid_str,
        )
        plan.batches.append(batch)
        plan.total_inputs += len(coins)
        plan.total_input_value_sats += total_in
        plan.total_fee_sats += est_fee
        plan.total_output_value_sats += out_val
        if on_progress is not None:
            on_progress(b_idx + 1, total_batches)

    return plan


# ---------------------------------------------------------------------------
# Optional Emergency Rescue Commitment Builder (WO-015)
# ---------------------------------------------------------------------------

def build_rescue_commitment_tx(
    wallet,
    aid_hex: str,
    sdp_hex: str,
    root_hex: str,
    *,
    burn_sats: int = pq.RESCUE_COMMIT_BURN,
    password: Optional[str] = None,
    sign: bool = True,
    change_addr: Optional[str] = None,
) -> PartialTransaction:
    """Build (and optionally sign) a canonical 103-byte MRC v1 commitment tx burning >= 0.01 MARS."""
    if not wallet.is_rescue_active():
        raise UserFacingException(
            _("Emergency Rescue commitments are disabled until H_r activates on this chain.")
        )
    if len(aid_hex) != 64 or len(sdp_hex) != 64 or len(root_hex) != 64:
        raise UserFacingException(_("aid, sdp, and root must each be 64-character hex strings"))
    aid = bytes.fromhex(aid_hex)
    sdp = bytes.fromhex(sdp_hex)
    root = bytes.fromhex(root_hex)
    max_burn = max(1_000_000_000, pq.RESCUE_COMMIT_BURN * 1000)  # 10 MARS safety cap
    if burn_sats < pq.RESCUE_COMMIT_BURN:
        raise UserFacingException(
            f"burn_sats ({burn_sats}) is below minimum COMMIT_BURN ({pq.RESCUE_COMMIT_BURN})"
        )
    if burn_sats > max_burn:
        raise UserFacingException(
            f"burn_sats ({burn_sats}) exceeds safety cap ({max_burn} sats)"
        )
    mrc_script = pq.build_rescue_commitment_script(aid, sdp, root)
    outputs = [PartialTxOutput(scriptpubkey=mrc_script, value=burn_sats)]
    coins = wallet.get_spendable_coins(None)
    tx = wallet.make_unsigned_transaction(coins=coins, outputs=outputs, change_addr=change_addr)
    if sign:
        wallet.sign_transaction(tx, password)
    return tx
