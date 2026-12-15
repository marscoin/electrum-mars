# Copyright (c) 2026 The Marscoin Core developers
# Distributed under the MIT software license, see the accompanying
# file LICENCE or http://www.opensource.org/licenses/mit-license.php.
"""Comprehensive tests for Marscoin Post-Quantum (WO-028):
  - 30/30 NIST ACVP SLH-DSA-SHA2-128s vectors (keyGen, sigVer, sigGen)
  - Full PQ HD v1 vectors (pq_hd_vectors.json) byte-exact vs Marscoin Core
  - 13/13 SignatureHashPQ vectors (p2wpqh_sighash_vectors.json)
  - P2WPQH address/script/witness framing & weight estimation (~8,061 WU / 2,016 vB)
  - End-to-end SLH-DSA transaction signing & verification
  - Pre-activation safety guards, mandatory PQ change, one-click batched migration,
    and MRC v1 Emergency Rescue commitment helper
"""

import json
import os
import unittest

from electrum_mars import bitcoin, constants, keystore, pq, pq_migration, pq_slhdsa
from electrum_mars.bitcoin import bfh
from electrum_mars.simple_config import SimpleConfig
from electrum_mars.transaction import (
    PartialTransaction,
    PartialTxInput,
    PartialTxOutput,
    Transaction,
    TxOutpoint,
    TxOutput,
    get_address_from_output_script,
    get_script_type_from_output_script,
)
from electrum_mars.util import UserFacingException
from electrum_mars.wallet import Standard_Wallet
from electrum_mars.wallet_db import WalletDB

from . import ElectrumTestCase

DATA_DIR = os.path.join(os.path.dirname(__file__), "data")


def _load_json(filename: str):
    with open(os.path.join(DATA_DIR, filename), "r", encoding="utf-8") as f:
        return json.load(f)


class TestSlhDsaACVP(ElectrumTestCase):
    """Verify vendored libslhdsa passes all 30 NIST ACVP FIPS 205 SLH-DSA-SHA2-128s vectors."""

    def test_acvp_30_vectors(self):
        self.assertTrue(
            pq_slhdsa.is_available(),
            "libslhdsa not built; run contrib/make_libslhdsa.sh first",
        )
        raw = _load_json("slh_dsa_sha2_128s_acvp.json")
        cases = [entry for entry in raw if isinstance(entry, dict)]
        self.assertEqual(len(cases), 30, f"expected 30 ACVP vectors, got {len(cases)}")

        keygen_n = sigver_n = siggen_n = 0
        for tc in cases:
            kind = tc["type"]
            if kind == "keyGen":
                pk, sk = pq_slhdsa.keygen_from_seeds(
                    bytes.fromhex(tc["skSeed"]),
                    bytes.fromhex(tc["skPrf"]),
                    bytes.fromhex(tc["pkSeed"]),
                )
                self.assertEqual(pk.hex().upper(), tc["pk"].upper(), f"keyGen pk tcId={tc['tcId']}")
                self.assertEqual(sk.hex().upper(), tc["sk"].upper(), f"keyGen sk tcId={tc['tcId']}")
                keygen_n += 1
            elif kind == "sigVer":
                ok = pq_slhdsa.verify_pure_raw(
                    bytes.fromhex(tc["pk"]),
                    bytes.fromhex(tc["message"]),
                    bytes.fromhex(tc["signature"]),
                    context=bytes.fromhex(tc["context"]),
                )
                self.assertEqual(ok, tc["testPassed"], f"sigVer tcId={tc['tcId']} ({tc.get('reason')})")
                sigver_n += 1
            elif kind == "sigGen":
                addrnd_hex = tc.get("additionalRandomness") or ""
                addrnd = bytes.fromhex(addrnd_hex) if addrnd_hex else None
                sig = pq_slhdsa.sign_pure_raw(
                    bytes.fromhex(tc["sk"]),
                    bytes.fromhex(tc["message"]),
                    context=bytes.fromhex(tc["context"]),
                    addrnd=addrnd,
                )
                self.assertEqual(sig.hex().upper(), tc["signature"].upper(), f"sigGen tcId={tc['tcId']}")
                self.assertTrue(
                    pq_slhdsa.verify_pure_raw(
                        bytes.fromhex(tc["pk"]),
                        bytes.fromhex(tc["message"]),
                        sig,
                        context=bytes.fromhex(tc["context"]),
                    )
                )
                siggen_n += 1
            else:
                self.fail(f"Unexpected ACVP vector type: {kind}")

        self.assertGreater(keygen_n, 0)
        self.assertGreater(sigver_n, 0)
        self.assertGreater(siggen_n, 0)
        self.assertEqual(keygen_n + sigver_n + siggen_n, 30)

    def test_p2wpqh_context_signing_and_fail_closed(self):
        pk, sk = pq_slhdsa.keygen()
        msg = b"\x42" * 32
        payload = pq_slhdsa.sign_message(sk, msg)
        self.assertEqual(len(payload), 1 + pq_slhdsa.SIG_SIZE)
        self.assertEqual(payload[0], pq_slhdsa.PARAM_SET_SLH_DSA_SHA2_128S)
        self.assertTrue(pq_slhdsa.verify_message(pk, msg, payload))

        # Bit flip fails
        bad = bytearray(payload)
        bad[100] ^= 0x01
        self.assertFalse(pq_slhdsa.verify_message(pk, msg, bytes(bad)))

        # Wrong context fails
        self.assertFalse(pq_slhdsa.verify_message(pk, msg, payload, context=b"wrong-context"))

        # Retired/unknown param sets fail closed
        self.assertFalse(pq_slhdsa.verify_message(pk, msg, b"\x00" + payload[1:]))
        with self.assertRaises(ValueError):
            pq_slhdsa.sign_message(sk, msg, param_set_id=0x00)


class TestPQHDVectors(ElectrumTestCase):
    """Verify PQ HD v1 matches Marscoin Core src/test/data/pq_hd_vectors.json byte-for-byte."""

    def test_pq_hd_vectors_exact_match(self):
        data = _load_json("pq_hd_vectors.json")
        total_keys = 0
        for vec in data["vectors"]:
            seed = bytes.fromhex(vec["seed"])
            root = pq.PQHDNode.from_seed(seed)
            self.assertEqual(root.key.hex(), vec["root"]["key"])
            self.assertEqual(root.chaincode.hex(), vec["root"]["chaincode"])
            self.assertEqual(root.encode(), vec["root"]["encoded"])
            self.assertEqual(pq.PQHDNode.decode(vec["root"]["encoded"]), root)
            self.assertEqual(root.node_id().hex(), vec["root"]["id"])
            self.assertEqual(root.encode_node_id(), vec["root"]["id_encoded"])
            self.assertEqual(pq.decode_pq_node_id(vec["root"]["id_encoded"]).hex(), vec["root"]["id"])

            for kv in vec["keys"]:
                leaf = root.derive_path(kv["path"])
                self.assertEqual(leaf.key.hex(), kv["key"])
                self.assertEqual(leaf.chaincode.hex(), kv["chaincode"])
                sk_seed, sk_prf, pk_seed = leaf.keygen_seeds(kv["parameter_set"])
                self.assertEqual(sk_seed.hex(), kv["sk_seed"])
                self.assertEqual(sk_prf.hex(), kv["sk_prf"])
                self.assertEqual(pk_seed.hex(), kv["pk_seed"])

                pk, _sk = leaf.derive_keypair(kv["parameter_set"])
                self.assertEqual(pk.hex(), kv["pubkey"])
                prog = pq.p2wpqh_program(pk, kv["parameter_set"])
                self.assertEqual(prog.hex(), kv["program"])

                coin_type = pq.parse_pq_path(kv["path"])[0] & ~pq.HARDENED
                net = constants.BitcoinMainnet if coin_type == 107 else constants.BitcoinMarsqnet
                addr = pq.program_to_p2wpqh(prog, net=net)
                self.assertEqual(addr, kv["address"])
                self.assertTrue(pq.is_p2wpqh_address(addr, net=net))
                self.assertEqual(
                    bitcoin.address_to_script(addr, net=net),
                    pq.p2wpqh_script_from_program(prog).hex(),
                )
                self.assertEqual(
                    get_address_from_output_script(pq.p2wpqh_script_from_program(prog), net=net),
                    addr,
                )
                self.assertEqual(
                    get_script_type_from_output_script(pq.p2wpqh_script_from_program(prog)),
                    "p2wpqh",
                )
                otype, payload = bitcoin.address_to_payload(addr, net=net)
                self.assertEqual(otype, bitcoin.OnchainOutputType.WITVER2_P2WPQH)
                self.assertEqual(payload, prog)
                total_keys += 1

        self.assertGreaterEqual(total_keys, 9)

    def test_bip39_mnemonic_matches_core_vector3(self):
        # BIP39 vector 1: 'abandon ... about' + passphrase 'TREZOR' must match vector 3 in pq_hd_vectors.json
        data = _load_json("pq_hd_vectors.json")
        v3 = data["vectors"][2]
        mnem = "abandon " * 11 + "about"
        seed = keystore.bip39_to_seed(mnem, "TREZOR")
        self.assertEqual(seed.hex(), v3["seed"])
        root = pq.PQHDNode.from_seed(seed)
        leaf = root.derive_path(pq.pq_key_path(107, 0, False, 0))
        pk, _ = leaf.derive_keypair()
        addr = pq.pubkey_to_p2wpqh(pk, net=constants.BitcoinMainnet)
        self.assertEqual(addr, v3["keys"][0]["address"])

    def test_unhardened_path_rejected(self):
        root = pq.PQHDNode.from_seed(bytes(range(16)))
        with self.assertRaises(ValueError):
            root.derive_child(0)
        with self.assertRaises(ValueError):
            pq.parse_pq_path("m/107h/0/0h/0h")


class TestP2WPQHSighashAndTx(ElectrumTestCase):
    """Verify all 13 SignatureHashPQ vectors, weight estimation, and tx signing."""

    def test_sighash_13_vectors(self):
        data = _load_json("p2wpqh_sighash_vectors.json")
        base_tx = Transaction(data["tx"])
        base_tx.deserialize()
        spent = data["spent_outputs"]
        self.assertEqual(len(data["vectors"]), 13)

        ptx = PartialTransaction.from_tx(base_tx)
        for i, sp in enumerate(spent):
            ptx.inputs()[i].witness_utxo = TxOutput(
                value=sp["amount"],
                scriptpubkey=bytes.fromhex(sp["scriptPubKey"]),
            )

        for vec in data["vectors"]:
            in_pos = vec["input_index"]
            ht = vec["hash_type"]
            param_id = vec["param_set_id"]
            pk = bytes.fromhex(vec["pubkey"])
            expected = vec["sighash"]

            if expected is None:
                with self.assertRaises(Exception, msg=vec["comment"]):
                    ptx.p2wpqh_sighash(in_pos, pk, param_set_id=param_id, hash_type=ht)
            else:
                got = ptx.p2wpqh_sighash(in_pos, pk, param_set_id=param_id, hash_type=ht)
                self.assertEqual(got.hex(), expected, vec["comment"])

    def test_p2wpqh_weight_estimate_and_roundtrip_signing(self):
        root = pq.PQHDNode.from_seed(bytes.fromhex("000102030405060708090a0b0c0d0e0f"))
        pk1, sk1 = root.derive_path("m/107h/0h/0h/0h").derive_keypair()
        pk2, _ = root.derive_path("m/107h/0h/0h/1h").derive_keypair()
        addr1 = pq.pubkey_to_p2wpqh(pk1, net=constants.BitcoinMainnet)
        addr2 = pq.pubkey_to_p2wpqh(pk2, net=constants.BitcoinMainnet)
        spk1 = pq.p2wpqh_script(pk1)

        txin = PartialTxInput(prevout=TxOutpoint(txid=b"\xaa" * 32, out_idx=0))
        txin.witness_utxo = TxOutput(value=500_000_000, scriptpubkey=spk1)
        txin.script_type = "p2wpqh"
        txin.num_sig = 1
        txin.pubkeys = [pk1]

        txout = PartialTxOutput.from_address_and_value(addr2, 499_990_000)
        tx = PartialTransaction.from_io([txin], [txout])
        tx.version = 2

        # Check weight & vsize estimation (~8,061 WU / ~2,016 vB per input!)
        in_w = Transaction.estimated_input_weight(txin, is_segwit_tx=True)
        self.assertEqual(in_w, pq.P2WPQH_INPUT_WEIGHT_EST)
        self.assertGreaterEqual(in_w, 8000)
        self.assertLessEqual(in_w, 8100)
        # guess_txintype_from_address must also estimate ~8,061 WU for unknown mars1z... input
        self.assertEqual(Transaction.guess_txintype_from_address(addr1), "p2wpqh")

        # Sign using SLH-DSA and verify witness stack + signature
        tx.sign({pk1.hex(): (sk1, False)})
        self.assertTrue(tx.is_complete())
        tx.finalize_psbt()
        raw_hex = tx.serialize()

        parsed = Transaction(raw_hex)
        parsed.deserialize()
        self.assertTrue(parsed.is_segwit())
        self.assertEqual(parsed.inputs()[0].script_sig, b"")
        # Witness stack: [7857B sig_payload (SIGHASH_DEFAULT), 0x01, 32B pubkey]
        wit = parsed.inputs()[0].witness
        self.assertIsNotNone(wit)
        # Recompute sighash & verify signature directly via libslhdsa
        sighash = tx.p2wpqh_sighash(0, pk1, hash_type=pq.PQ_SIGHASH_DEFAULT)
        # Parse witness stack items: count=3, push(7857), push(1), push(32)
        self.assertEqual(wit[0], 3)
        self.assertEqual(wit[1], 0xfd)
        sig_len = int.from_bytes(wit[2:4], "little")
        self.assertEqual(sig_len, pq.P2WPQH_SIG_PAYLOAD_DEFAULT_LEN)
        sig_payload = wit[4:4 + sig_len]
        self.assertTrue(pq_slhdsa.verify_message(pk1, sighash, sig_payload))
        self.assertEqual(wit[4 + sig_len:4 + sig_len + 2], b"\x01\x01")
        self.assertEqual(wit[4 + sig_len + 2:], bytes([32]) + pk1)


class TestPQWalletGuardsAndMigration(ElectrumTestCase):
    """Test pre-activation guards, mandatory PQ change, batched migration, and MRC helper."""

    def _make_bip39_wallet(self, *, pq_activation_height: int) -> Standard_Wallet:
        mnem = "abandon " * 11 + "about"
        root_seed = keystore.bip39_to_seed(mnem, "TREZOR")
        ks = keystore.from_bip43_rootseed(root_seed, "m/44'/2'/0'", xtype="standard")
        ks.add_seed(mnem)
        ks.passphrase = "TREZOR"
        ks._seed_type = "bip39"
        db = WalletDB("", manual_upgrades=False)
        db.put("wallet_type", "standard")
        db.put("keystore", ks.dump())
        config = SimpleConfig({"pq_activation_height": pq_activation_height})
        w = Standard_Wallet(db, None, config=config)
        return w

    def _add_funding_tx(self, wallet: Standard_Wallet, outputs, *, height: int = 100) -> str:
        fake_in = PartialTxInput(prevout=TxOutpoint(txid=os.urandom(32), out_idx=0))
        fake_in.script_sig = b"\x01\x01"
        ptx = PartialTransaction.from_io([fake_in], list(outputs))
        ptx.version = 2
        tx = Transaction(ptx.serialize_to_network())
        tx.deserialize()
        txid = tx.txid()
        wallet.adb.receive_tx_callback(txid, tx, height)
        return txid

    def test_pre_activation_guards_block_pq_ops(self):
        # pq_activation_height=0 -> inactive (mainnet before H_pq is scheduled)
        w = self._make_bip39_wallet(pq_activation_height=0)
        self.assertFalse(w.is_pq_active())

        st = pq_migration.get_quantum_migration_status(w)
        self.assertEqual(st["migration_enabled"], False)
        self.assertEqual(st["phase"], "inactive")

        with self.assertRaises(UserFacingException):
            pq_migration.get_new_pq_address(w, password=None)
        with self.assertRaises(UserFacingException):
            pq_migration.plan_and_execute_pq_migration(w, dry_run=True)

        # Fund a legacy UTXO and verify make_unsigned_transaction refuses paying to mars1z...
        leg_addr = w.get_receiving_addresses()[0]
        self._add_funding_tx(w, [PartialTxOutput.from_address_and_value(leg_addr, 500_000_000)])

        sample_pq = "mars1zdu4vwpa02v7ca86ksqwq3tdhedjvlex77ldcwfawttuqjprn4kcs7jgkrp"
        coins = w.get_utxos()
        with self.assertRaises(UserFacingException):
            w.make_unsigned_transaction(
                coins=coins,
                outputs=[PartialTxOutput.from_address_and_value(sample_pq, 100_000_000)],
                fee=10_000,
            )
        # Also refuses PQ change_addr pre-activation
        with self.assertRaises(UserFacingException):
            w.make_unsigned_transaction(
                coins=coins,
                outputs=[PartialTxOutput.from_address_and_value(leg_addr, 100_000_000)],
                fee=10_000,
                change_addr=sample_pq,
            )

        # Also refuses signing a P2WPQH input pre-activation
        root = pq.PQHDNode.from_seed(keystore.bip39_to_seed("abandon " * 11 + "about", "TREZOR"))
        pk0, _ = root.derive_path("m/107h/0h/0h/0h").derive_keypair()
        txin = PartialTxInput(prevout=TxOutpoint(txid=b"\x11" * 32, out_idx=0))
        txin.witness_utxo = TxOutput(value=200_000_000, scriptpubkey=pq.p2wpqh_script(pk0))
        txin.script_type = "p2wpqh"
        txin.pubkeys = [pk0]
        ptx = PartialTransaction.from_io([txin], [PartialTxOutput.from_address_and_value(leg_addr, 199_900_000)])
        with self.assertRaises(UserFacingException):
            w.sign_transaction(ptx, password=None)

        # Audit M2 guard: refuses signing a legacy-input tx paying to a mars1z... output pre-activation!
        leg_coin = w.get_utxos()[0]
        ptx_out_pq = PartialTransaction.from_io(
            [leg_coin],
            [PartialTxOutput.from_address_and_value(sample_pq, 499_900_000)],
        )
        with self.assertRaises(UserFacingException):
            w.sign_transaction(ptx_out_pq, password=None)

        # Pre-H_r guard: refuses building an MRC v1 rescue commitment before activation!
        with self.assertRaises(UserFacingException):
            pq_migration.build_rescue_commitment_tx(w, "11" * 32, "22" * 32, "33" * 32, password=None)

    def test_locked_mainnet_height_and_marsqnet_genesis(self):
        self.assertEqual(constants.BitcoinMainnet.PQ_ACTIVATION_HEIGHT, 3_642_000)
        self.assertEqual(constants.BitcoinMainnet.RESCUE_ACTIVATION_HEIGHT, 3_642_000)
        self.assertEqual(constants.BitcoinMainnet.PQ_REORG_MARGIN, 6)
        self.assertEqual(
            constants.BitcoinMarsqnet.GENESIS,
            "61174bcc4b3b9face187ef053b97aad26a07ab227a6647cc6ef38f21d0249a08",
        )
        self.assertEqual(constants.BitcoinMarsqnet.SEGWIT_HRP, "mqt")
        self.assertEqual(constants.BitcoinMarsqnet.PQ_ACTIVATION_HEIGHT, 1)
        self.assertEqual(constants.BitcoinMarsqnet.RESCUE_ACTIVATION_HEIGHT, 1)

        # Consensus activation vs wallet +6-block reorg safety margin on mainnet
        self.assertFalse(constants.BitcoinMainnet.is_pq_active(3_641_999))
        self.assertTrue(constants.BitcoinMainnet.is_pq_active(3_642_000))
        self.assertFalse(constants.BitcoinMainnet.is_pq_wallet_safe(3_641_999))
        self.assertFalse(constants.BitcoinMainnet.is_pq_wallet_safe(3_642_004))
        self.assertTrue(constants.BitcoinMainnet.is_pq_wallet_safe(3_642_005))

    def test_mandatory_pq_change_and_pq_spend(self):
        w = self._make_bip39_wallet(pq_activation_height=1)
        self.assertTrue(w.is_pq_active())

        pq_recv = pq_migration.get_new_pq_address(w, password=None, for_change=False)
        self.assertTrue(pq_recv["address"].startswith("mars1z"))
        self.assertTrue(w.is_mine(pq_recv["address"]))
        self.assertFalse(w.is_change(pq_recv["address"]))

        # Fund PQ address
        self._add_funding_tx(w, [PartialTxOutput.from_address_and_value(pq_recv["address"], 1_000_000_000)])
        pq_coins = w.get_utxos()
        self.assertEqual(len(pq_coins), 1)
        leg_dest = w.get_receiving_addresses()[0]

        # Without any PQ change address derived yet, spending PQ with change MUST fail closed!
        with self.assertRaises(UserFacingException):
            w.make_unsigned_transaction(
                coins=pq_coins,
                outputs=[PartialTxOutput.from_address_and_value(leg_dest, 100_000_000)],
                fee=50_000,
            )

        # Derive a PQ change address
        pq_chg = pq_migration.get_new_pq_address(w, password=None, for_change=True)
        self.assertTrue(w.is_change(pq_chg["address"]))

        # Explicit legacy change_addr when spending PQ input MUST be refused!
        with self.assertRaises(UserFacingException):
            w.make_unsigned_transaction(
                coins=pq_coins,
                outputs=[PartialTxOutput.from_address_and_value(leg_dest, 100_000_000)],
                fee=50_000,
                change_addr=w.get_change_addresses()[0],
            )

        # Default change automatically routes to PQ change address, and wallet signs PQ input cleanly!
        tx = w.make_unsigned_transaction(
            coins=pq_coins,
            outputs=[PartialTxOutput.from_address_and_value(leg_dest, 100_000_000)],
            fee=50_000,
        )
        change_outs = [o for o in tx.outputs() if o.address != leg_dest]
        self.assertEqual(len(change_outs), 1)
        self.assertEqual(change_outs[0].address, pq_chg["address"])
        self.assertTrue(pq.is_p2wpqh_address(change_outs[0].address))

        w.sign_transaction(tx, password=None)
        self.assertTrue(tx.is_complete())
        self.assertGreaterEqual(tx.estimated_weight(), 8000)

    def test_batched_migration_exposed_first_dust_skip_and_fresh_dests(self):
        w = self._make_bip39_wallet(pq_activation_height=1)
        addrs = w.get_receiving_addresses()

        # 1. Create an EXPOSED reused address (fund twice, spend first UTXO)
        reused_addr = addrs[0]
        t_exp1 = self._add_funding_tx(w, [PartialTxOutput.from_address_and_value(reused_addr, 300_000_000)])
        self._add_funding_tx(w, [PartialTxOutput.from_address_and_value(reused_addr, 400_000_000)])
        # Record a spend of t_exp1 so reused_addr's pubkey is exposed!
        spend_in = PartialTxInput(prevout=TxOutpoint(txid=bfh(t_exp1), out_idx=0))
        spend_in.script_sig = b"\x01\x01"
        spend_ptx = PartialTransaction.from_io(
            [spend_in],
            [PartialTxOutput.from_address_and_value(addrs[9], 299_900_000)],
        )
        spend_tx = Transaction(spend_ptx.serialize_to_network())
        spend_tx.deserialize()
        w.adb.receive_tx_callback(spend_tx.txid(), spend_tx, 101)

        # 2. Fund 6 fresh hashed addresses + 1 tiny dust output (10,000 sat)
        for i in range(1, 7):
            self._add_funding_tx(w, [PartialTxOutput.from_address_and_value(addrs[i], 100_000_000)])
        self._add_funding_tx(w, [PartialTxOutput.from_address_and_value(addrs[8], 10_000)])

        st = pq_migration.get_quantum_migration_status(w)
        self.assertEqual(st["phase"], "active")
        self.assertEqual(st["legacy_exposed_utxo_count"], 1)
        self.assertEqual(st["legacy_exposed_balance_sats"], 400_000_000)
        # 6 fresh + addrs[9] (299.9M) + dust (10k) = 8 hashed UTXOs
        self.assertEqual(st["legacy_hashed_utxo_count"], 8)

        # Dry run exposed_first covers ONLY the 400M exposed UTXO
        plan_exp = pq_migration.plan_and_execute_pq_migration(w, mode="exposed_first", dry_run=True)
        self.assertEqual(plan_exp.total_inputs, 1)
        self.assertEqual(plan_exp.total_input_value_sats, 400_000_000)
        self.assertEqual(plan_exp.batches[0].exposure_class, "exposed")

        # High fee rate skips the 10,000-sat dust UTXO cleanly (148 vB * 1000 sat/vB = 148,000 sat >> 10,000 sat)
        plan_dust = pq_migration.plan_and_execute_pq_migration(
            w, mode="all", dry_run=True, feerate_sat_vb=1000.0,
        )
        self.assertEqual(plan_dust.skipped_dust_inputs, 1)
        self.assertEqual(plan_dust.total_inputs, 8)

        # Execute multi-batch sweep with small max_tx_weight=2500 -> multiple signed batches,
        # distinct fresh mars1z... per batch, progress callback invoked on every batch!
        progress_calls = []
        exec_plan = pq_migration.plan_and_execute_pq_migration(
            w,
            password=None,
            mode="all",
            dry_run=False,
            feerate_sat_vb=2.0,
            max_tx_weight=2500,
            on_progress=lambda done, total: progress_calls.append((done, total)),
        )
        self.assertGreater(len(exec_plan.batches), 1)
        self.assertEqual(len(progress_calls), len(exec_plan.batches))
        self.assertEqual(progress_calls[-1][0], len(exec_plan.batches))

        dests = [b.destination for b in exec_plan.batches]
        self.assertEqual(len(dests), len(set(dests)))
        for b in exec_plan.batches:
            self.assertTrue(b.destination.startswith("mars1z"))
            self.assertIsNotNone(b.tx)
            self.assertTrue(b.tx.is_complete())
            self.assertLessEqual(b.estimated_weight, 2500)

    def test_rescue_commitment_helper(self):
        root = b"\x22" * 32
        aid = pq.compute_rescue_aid(pq.RESCUE_SECRET_KEY, b"\x02" + b"\x11" * 32)
        sdp = pq.compute_rescue_sdp(pq.RESCUE_SECRET_KEY, b"\x02" + b"\x11" * 32, root)
        spk = pq.build_rescue_commitment_script(aid, sdp, root)
        self.assertEqual(len(spk), 103)
        self.assertEqual(spk[:7], b"\x6a\x4c\x64MRC\x01")
        self.assertEqual(spk[7:39], aid)
        self.assertEqual(spk[39:71], sdp)
        self.assertEqual(spk[71:103], root)

        w = self._make_bip39_wallet(pq_activation_height=1)
        self._add_funding_tx(w, [PartialTxOutput.from_address_and_value(w.get_receiving_addresses()[0], 500_000_000)])
        with self.assertRaises(UserFacingException):
            pq_migration.build_rescue_commitment_tx(w, aid.hex(), sdp.hex(), root.hex(), burn_sats=999_999)
        with self.assertRaises(UserFacingException):
            pq_migration.build_rescue_commitment_tx(w, aid.hex(), sdp.hex(), root.hex(), burn_sats=5_000_000_000)
        tx = pq_migration.build_rescue_commitment_tx(w, aid.hex(), sdp.hex(), root.hex(), password=None)
        self.assertTrue(tx.is_complete())
        self.assertTrue(any(o.scriptpubkey == spk and o.value == pq.RESCUE_COMMIT_BURN for o in tx.outputs()))


if __name__ == "__main__":
    unittest.main()
