import os
import unittest
from pathlib import Path
from unittest import mock

from electrum_mars.simple_config import SimpleConfig
from electrum_mars.tests import ElectrumTestCase
from electrum_mars.wallet import Imported_Wallet, Standard_Wallet
from electrum_mars.wallet_db import WalletDB
from electrum_mars.keystore import from_bip43_rootseed, Imported_KeyStore


REPO_ROOT = Path(__file__).resolve().parents[2]
LIVE_DONATION_ADDRESSES = (
    'MCJEbgisZAqG3BiCcdp73b439UzkAYg2YQ',
    'MARSocNh46xszubKP94ikV3awGLxQfiscx',
)


def _make_hd_wallet(use_change_override=None):
    db = WalletDB('', manual_upgrades=False)
    ks = from_bip43_rootseed(
        bytes(range(64)),
        derivation="m/44'/2'/0'",
        xtype='standard',
    )
    db.put('keystore', ks.dump())
    db.put('wallet_type', 'standard')
    if use_change_override is not None:
        db.put('use_change', use_change_override)
    return Standard_Wallet(db, None, config=SimpleConfig())


def _make_imported_wallet(*, watch_only=False):
    db = WalletDB('', manual_upgrades=False)
    db.put('wallet_type', 'imported')
    if not watch_only:
        ks = Imported_KeyStore({})
        db.put('keystore', ks.dump())
    return Imported_Wallet(db, None, config=SimpleConfig())


class TestAddressHygieneWO004(ElectrumTestCase):

    def test_hd_wallet_defaults_use_change_true_and_no_warning(self):
        w = _make_hd_wallet()
        self.assertTrue(w.is_deterministic())
        self.assertTrue(w.use_change)
        self.assertFalse(w.needs_hd_sweep_warning())
        self.assertIsNone(w.get_address_hygiene_warning())

    def test_hd_wallet_warns_when_use_change_disabled(self):
        w = _make_hd_wallet(use_change_override=False)
        self.assertFalse(w.use_change)
        self.assertFalse(w.needs_hd_sweep_warning())
        msg = w.get_address_hygiene_warning()
        self.assertIsNotNone(msg)
        self.assertIn('Use change addresses', msg)

    def test_imported_privkey_wallet_flags_hd_sweep_warning(self):
        w = _make_imported_wallet(watch_only=False)
        self.assertFalse(w.is_deterministic())
        self.assertFalse(w.use_change)
        self.assertTrue(w.needs_hd_sweep_warning())
        msg = w.get_address_hygiene_warning()
        self.assertIsNotNone(msg)
        self.assertIn('HD seed wallet', msg)

    def test_watch_only_imported_wallet_does_not_flag_sweep_warning(self):
        w = _make_imported_wallet(watch_only=True)
        self.assertTrue(w.is_watching_only())
        self.assertFalse(w.needs_hd_sweep_warning())
        self.assertIsNone(w.get_address_hygiene_warning())

    def test_get_receiving_address_logs_warning_when_forced_to_reuse(self):
        w = _make_hd_wallet()
        addrs = w.get_receiving_addresses()
        self.assertGreater(len(addrs), 0)
        with mock.patch.object(w.adb, 'is_used', return_value=True), \
             mock.patch.object(w.logger, 'warning') as warn_mock:
            chosen = w.get_receiving_address()
            self.assertEqual(chosen, addrs[0])
            warn_mock.assert_called_once()
            self.assertIn('reusing', warn_mock.call_args[0][0])

    def test_no_live_fixed_donation_addresses_in_docs_or_source(self):
        skip_dirs = {'.git', 'venv', 'electrum-env', 'build', 'dist', '__pycache__', 'tests'}
        hits = []
        for root, dirs, files in os.walk(REPO_ROOT):
            dirs[:] = [d for d in dirs if d not in skip_dirs]
            for name in files:
                if not name.endswith(('.py', '.md', '.rst', '.txt', '.json')):
                    continue
                path = Path(root) / name
                text = path.read_text(encoding='utf-8', errors='ignore')
                for addr in LIVE_DONATION_ADDRESSES:
                    if addr in text:
                        hits.append((str(path.relative_to(REPO_ROOT)), addr))
        self.assertEqual(hits, [])


if __name__ == '__main__':
    unittest.main()
