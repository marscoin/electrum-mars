import asyncio
import os
import time
from types import SimpleNamespace

from electrum_mars.atomic_swap_htlc import (
    BTC_TIMELOCK_BLOCKS, MARS_MAKER_TIMELOCK_BLOCKS, MARS_TIMELOCK_BLOCKS, Chain,
    create_htlc_script,
    generate_keypair, generate_preimage, htlc_to_p2wsh_address)
from electrum_mars.crypto import hash_160, sha256, sha256d
from electrum_mars.plugins.atomic_swap import safety
from electrum_mars.plugins.atomic_swap.swap_engine import SwapEngine, SwapRole, SwapState
from electrum_mars.plugins.atomic_swap.swap_worker import SwapWorker

from . import ElectrumTestCase

BTC_H = 900_000
MARS_H = 3_000_000
MARS_SAT = 100 * 10**8
BTC_SAT = 3_652


# ---------------------------------------------------------------- refund clocks

class TestRefundClocks(ElectrumTestCase):

    def test_fresh_offer_is_safe(self):
        # What makers lock now.
        self.assertIsNone(safety.refund_order_problem(
            MARS_H + MARS_MAKER_TIMELOCK_BLOCKS, MARS_H, BTC_H + BTC_TIMELOCK_BLOCKS, BTC_H))

    def test_old_short_maker_lock_is_refused(self):
        # 234 blocks can pass in under four hours; the Bitcoin refund may take five.
        problem = safety.refund_order_problem(
            MARS_H + MARS_TIMELOCK_BLOCKS, MARS_H, BTC_H + BTC_TIMELOCK_BLOCKS, BTC_H)
        self.assertIn('reclaim the MARS too soon', problem)

    def test_lock_needs_about_352_blocks_left(self):
        ok = safety.refund_order_problem(MARS_H + 352, MARS_H, BTC_H + BTC_TIMELOCK_BLOCKS, BTC_H)
        short = safety.refund_order_problem(MARS_H + 351, MARS_H, BTC_H + BTC_TIMELOCK_BLOCKS, BTC_H)
        self.assertIsNone(ok)
        self.assertIsNotNone(short)

    def test_maker_lock_outlasts_btc_refund_in_a_block_burst(self):
        # Mainnet, 2026-11-10: the fastest 234-block stretch took ~3.96 h.
        burst_block_sec = 3.96 * 3600 / 234
        btc_refund = BTC_TIMELOCK_BLOCKS * safety.BTC_BLOCK_SEC * safety.BTC_SLOW
        self.assertLess(MARS_TIMELOCK_BLOCKS * burst_block_sec, btc_refund)   # why 234 was too short
        self.assertGreater(MARS_MAKER_TIMELOCK_BLOCKS * burst_block_sec,
                           btc_refund + safety.MIN_REFUND_GAP_SEC)

    def test_offer_aged_past_its_margin_is_unsafe(self):
        # A 480-block offer has about 128 blocks of slack before it is refused.
        problem = safety.refund_order_problem(
            MARS_H + MARS_MAKER_TIMELOCK_BLOCKS - 130, MARS_H, BTC_H + BTC_TIMELOCK_BLOCKS, BTC_H)
        self.assertIn('reclaim the MARS too soon', problem)

    def test_mars_refund_before_btc_refund_is_unsafe(self):
        self.assertIsNotNone(safety.refund_order_problem(
            MARS_H + 10, MARS_H, BTC_H + BTC_TIMELOCK_BLOCKS, BTC_H))

    def test_btc_refund_in_the_past_is_unsafe(self):
        # A taker on an old version that guessed the Bitcoin height.
        self.assertIsNotNone(safety.btc_window_problem(850_000 + 24, BTC_H))

    def test_missing_heights(self):
        self.assertIn('missing', safety.refund_order_problem(MARS_H + 234, 0, BTC_H + 24, BTC_H))
        self.assertIn('missing', safety.btc_window_problem(BTC_H + 24, None))

    def test_btc_window(self):
        self.assertIsNone(safety.btc_window_problem(BTC_H + 24, BTC_H))
        self.assertIsNone(safety.btc_window_problem(BTC_H + 16, BTC_H))
        self.assertIn('left before', safety.btc_window_problem(BTC_H + 15, BTC_H))
        self.assertIn('left before', safety.btc_window_problem(BTC_H + 12, BTC_H))

    def test_maker_claim_margin(self):
        # Claiming reveals the secret; it must confirm long before the
        # buyer's refund opens, even with slow blocks or a fee spike.
        self.assertEqual(safety.MAKER_CLAIM_MARGIN_BLOCKS, 12)
        self.assertIsNone(safety.maker_claim_problem(BTC_H + 12, BTC_H))
        self.assertIsNotNone(safety.maker_claim_problem(BTC_H + 11, BTC_H))
        self.assertIsNotNone(safety.maker_claim_problem(BTC_H + 3, BTC_H))
        self.assertIn('only 0', safety.maker_claim_problem(BTC_H - 5, BTC_H))
        self.assertIsNotNone(safety.maker_claim_problem(BTC_H + 24, None))

    def test_confirmations(self):
        self.assertEqual(safety.confirmations(0, 100), 0)
        self.assertEqual(safety.confirmations(-1, 100), 0)
        self.assertEqual(safety.confirmations(100, 100), 1)
        self.assertEqual(safety.confirmations(99, 100), 2)


# ---------------------------------------------------------------- lockbox

class TestExpectedLockbox(ElectrumTestCase):

    def setUp(self):
        super().setUp()
        _, self.hash160 = generate_preimage()
        _, self.taker = generate_keypair()
        _, self.maker = generate_keypair()

    def test_matches_what_the_maker_builds(self):
        # Same construction as SwapEngine.set_peer_info on the maker side.
        script = create_htlc_script(self.hash160, recipient_pubkey=self.taker,
                                    sender_pubkey=self.maker, locktime=MARS_H + 234)
        got_script, got_addr = safety.expected_mars_htlc(
            self.hash160.hex(), self.taker.hex(), self.maker.hex(), MARS_H + 234)
        self.assertEqual(got_script, script)
        self.assertEqual(got_addr, htlc_to_p2wsh_address(script, Chain.MARS))

    def test_roles_or_locktime_change_the_lockbox(self):
        _, addr = safety.expected_mars_htlc(
            self.hash160.hex(), self.taker.hex(), self.maker.hex(), MARS_H + 234)
        _, swapped = safety.expected_mars_htlc(
            self.hash160.hex(), self.maker.hex(), self.taker.hex(), MARS_H + 234)
        _, shorter = safety.expected_mars_htlc(
            self.hash160.hex(), self.taker.hex(), self.maker.hex(), MARS_H + 20)
        self.assertNotEqual(addr, swapped)
        self.assertNotEqual(addr, shorter)


class TestPickFunding(ElectrumTestCase):
    ADDR = 'expected'

    def out(self, address=ADDR, value=MARS_SAT, height=MARS_H - 1, txid='aa'):
        return {'txid': txid, 'vout': 0, 'address': address, 'value': value, 'height': height}

    def test_nothing_yet(self):
        funding, status = safety.pick_mars_funding([], self.ADDR, MARS_SAT, MARS_H)
        self.assertIsNone(funding)
        self.assertIn('Waiting for the seller', status)

    def test_ignores_wrong_address_and_short_amount(self):
        funding, status = safety.pick_mars_funding(
            [self.out(address='other'), self.out(value=MARS_SAT - 1)],
            self.ADDR, MARS_SAT, MARS_H)
        self.assertIsNone(funding)
        self.assertIn('Waiting for the seller', status)

    def test_waits_for_confirmations(self):
        for height, seen in ((0, 0), (MARS_H, 1)):
            funding, status = safety.pick_mars_funding(
                [self.out(height=height)], self.ADDR, MARS_SAT, MARS_H)
            self.assertIsNone(funding)
            self.assertIn(f'({seen}/2)', status)

    def test_picks_the_matching_confirmed_output(self):
        funding, status = safety.pick_mars_funding(
            [self.out(address='other', txid='bad'), self.out(height=0, txid='new'),
             self.out(txid='good')],
            self.ADDR, MARS_SAT, MARS_H)
        self.assertEqual(status, 'verified')
        self.assertEqual((funding['txid'], funding['confirmations']), ('good', 2))


# ---------------------------------------------------------------- taker verification

def _raw_tx_paying(witness_script: bytes, value: int) -> str:
    """A minimal legacy-serialized transaction with one P2WSH output."""
    spk = bytes([0x00, 0x20]) + sha256(witness_script)
    return (
        (2).to_bytes(4, 'little')
        + b'\x01' + b'\x11' * 32 + b'\x00\x00\x00\x00' + b'\x00' + b'\xff' * 4
        + b'\x01' + value.to_bytes(8, 'little') + bytes([len(spk)]) + spk
        + b'\x00' * 4
    ).hex()


def _txid(raw_hex: str) -> str:
    return sha256d(bytes.fromhex(raw_hex))[::-1].hex()


class FakeSession:
    def __init__(self, unspent):
        self.unspent = unspent

    async def send_request(self, method, params):
        if method == 'blockchain.scripthash.listunspent':
            return self.unspent
        if method == 'blockchain.scripthash.repair':
            return []
        raise Exception(f'unexpected {method}')


class FakeNetwork:
    def __init__(self, height, unspent=(), txs=None, merkle_roots=None):
        self.height = height
        self.interface = SimpleNamespace(session=FakeSession(list(unspent)))
        self.txs = txs or {}
        self.merkle_roots = merkle_roots or {}   # height -> merkle_root in our headers
        self.broadcast = []

    async def broadcast_transaction(self, tx):
        self.broadcast.append(tx)

    def get_local_height(self):
        return self.height

    async def get_transaction(self, txid):
        return self.txs[txid]

    async def get_merkle_for_transaction(self, txid, height):
        return {'merkle': [], 'pos': 0, 'block_height': height}   # single-tx block

    def blockchain(self):
        roots = self.merkle_roots
        return SimpleNamespace(read_header=lambda h: (
            {'merkle_root': roots[h]} if h in roots else None))


class FakeBtc:
    def __init__(self, height=BTC_H, paid=None):
        self.height = height
        self.paid = paid

    async def get_block_height(self):
        return self.height

    async def check_htlc_funded(self, address, amount, min_confirmations=1):
        return self.paid


class TakerHarness(ElectrumTestCase):
    """A taker swap against fake Marscoin and Bitcoin networks."""

    def setUp(self):
        super().setUp()
        _, self.hash160 = generate_preimage()
        _, self.maker = generate_keypair()
        self.engine = SwapEngine(None, FakeNetwork(MARS_H), self.electrum_path)
        self.engine.btc_monitor = FakeBtc()

    def run_coro(self, coro):
        return asyncio.run_coroutine_threadsafe(coro, self.asyncio_loop).result(10)

    def new_swap(self, mars_locktime=MARS_H + MARS_MAKER_TIMELOCK_BLOCKS, offer_address='',
                 btc_height=BTC_H, mars_amount_sat=MARS_SAT):
        return self.engine.create_taker_swap(
            mars_amount_sat=mars_amount_sat, btc_amount_sat=BTC_SAT,
            payment_hash160=self.hash160.hex(), peer_pubkey=self.maker.hex(),
            mars_htlc_address=offer_address, mars_htlc_script='',
            mars_locktime=mars_locktime, current_btc_height=btc_height)

    def lock_mars(self, swap, value=MARS_SAT, height=MARS_H - 1, in_our_headers=True,
                  pay_script=None):
        """The maker funds a lockbox; returns its txid."""
        script = pay_script or safety.expected_mars_htlc(
            swap.payment_hash160, swap.my_pubkey, swap.peer_pubkey, swap.mars_locktime)[0]
        _, address = safety.expected_mars_htlc(
            swap.payment_hash160, swap.my_pubkey, swap.peer_pubkey, swap.mars_locktime)
        raw = _raw_tx_paying(script, value)
        txid = _txid(raw)
        roots = {height: txid} if in_our_headers else {}
        self.engine.network = FakeNetwork(
            MARS_H, unspent=[{'tx_hash': txid, 'tx_pos': 0, 'value': value, 'height': height}],
            txs={txid: raw}, merkle_roots=roots)
        return txid, address

    def verify(self, swap):
        return self.run_coro(self.engine.verify_taker_mars_lock(swap.swap_id))


class TestTakerVerification(TakerHarness):

    def test_waits_until_the_lock_exists(self):
        swap = self.verify(self.new_swap())
        self.assertFalse(swap.mars_verified)
        self.assertEqual(swap.state, SwapState.CREATED.value)
        self.assertIn('Waiting for the seller', swap.verify_status)
        self.assertTrue(swap.mars_htlc_address)   # filled in from our own values

    def test_verifies_a_confirmed_lock(self):
        swap = self.new_swap()
        txid, address = self.lock_mars(swap)
        swap = self.verify(swap)
        self.assertTrue(swap.mars_verified)
        self.assertEqual((swap.mars_funding_txid, swap.mars_funding_vout), (txid, 0))
        self.assertEqual(swap.mars_htlc_address, address)
        self.assertTrue(self.engine.get_swap(swap.swap_id).mars_verified)

    def test_waits_for_two_confirmations(self):
        swap = self.new_swap()
        self.lock_mars(swap, height=MARS_H)
        swap = self.verify(swap)
        self.assertFalse(swap.mars_verified)
        self.assertIn('(1/2)', swap.verify_status)

    def test_server_cannot_invent_a_lock(self):
        # The server reports an output, but our headers don't contain it.
        swap = self.new_swap()
        self.lock_mars(swap, in_our_headers=False)
        swap = self.verify(swap)
        self.assertFalse(swap.mars_verified)
        self.assertEqual(swap.state, SwapState.CREATED.value)

    def test_server_cannot_lie_about_the_amount(self):
        swap = self.new_swap()
        txid, _ = self.lock_mars(swap, value=MARS_SAT - 1)
        # The server claims the full amount; the transaction itself says otherwise.
        self.engine.network.interface.session.unspent[0]['value'] = MARS_SAT
        swap = self.verify(swap)
        self.assertFalse(swap.mars_verified)

    def test_lock_with_other_terms_does_not_count(self):
        swap = self.new_swap()
        _, other_key = generate_keypair()
        wrong = create_htlc_script(self.hash160, recipient_pubkey=other_key,
                                   sender_pubkey=self.maker, locktime=swap.mars_locktime)
        self.lock_mars(swap, pay_script=wrong)
        swap = self.verify(swap)
        self.assertFalse(swap.mars_verified)

    def test_mismatched_offer_address_fails(self):
        swap = self.verify(self.new_swap(offer_address='mars1qsomethingelse'))
        self.assertEqual(swap.state, SwapState.FAILED.value)
        self.assertTrue(swap.error_msg.startswith('Do not send BTC'))

    def test_unsafe_refund_order_fails(self):
        swap = self.new_swap(mars_locktime=MARS_H + 60)
        self.lock_mars(swap)
        swap = self.verify(swap)
        self.assertEqual(swap.state, SwapState.FAILED.value)
        self.assertFalse(swap.mars_verified)
        self.assertIn('reclaim the MARS too soon', swap.error_msg)

    def test_btc_refund_in_the_past_fails(self):
        swap = self.verify(self.new_swap(btc_height=850_000))
        self.assertEqual(swap.state, SwapState.FAILED.value)

    def test_never_fails_a_swap_that_was_already_paid(self):
        # Swaps started on 4.4.1 may have paid before this check existed.
        self.engine.btc_monitor = FakeBtc(paid={'txid': 'bb' * 32, 'vout': 0})
        swap = self.verify(self.new_swap(mars_locktime=MARS_H + 60))
        self.assertEqual(swap.state, SwapState.CREATED.value)
        self.assertTrue(swap.error_msg.startswith('Do not send BTC'))

    def test_waits_when_heights_are_unknown(self):
        self.engine.btc_monitor = FakeBtc(height=None)
        swap = self.verify(self.new_swap(mars_locktime=MARS_H + 60))
        self.assertEqual(swap.state, SwapState.CREATED.value)
        self.assertIsNone(swap.error_msg)


# ---------------------------------------------------------------- maker acceptance check

class TestMakerAcceptance(ElectrumTestCase):

    def check(self, btc_locktime, mars_locktime=MARS_H + MARS_MAKER_TIMELOCK_BLOCKS):
        swap = SimpleNamespace(mars_locktime=mars_locktime)
        return SwapWorker._acceptance_problem(
            swap, {'btc_locktime': btc_locktime}, BTC_H, MARS_H)

    def test_normal_acceptance(self):
        self.assertIsNone(self.check(BTC_H + BTC_TIMELOCK_BLOCKS))

    def test_offer_made_with_the_old_short_lock_is_declined(self):
        self.assertIsNotNone(self.check(BTC_H + BTC_TIMELOCK_BLOCKS,
                                        mars_locktime=MARS_H + MARS_TIMELOCK_BLOCKS))

    def test_refund_too_soon(self):
        self.assertIsNotNone(self.check(BTC_H + 5))

    def test_refund_too_late_for_our_mars_refund(self):
        self.assertIsNotNone(self.check(BTC_H + 200))

    def test_garbage(self):
        for bad in (None, '900024', 0, -1, True, 900024.0):
            self.assertIsNotNone(self.check(bad), bad)


# ---------------------------------------------------------------- maker lock length and expiry

class TestMakerLock(ElectrumTestCase):

    def setUp(self):
        super().setUp()
        self.network = FakeNetwork(MARS_H)
        self.engine = SwapEngine(None, self.network, self.electrum_path)
        self.worker = SwapWorker(self.engine)

    def maker_swap(self, age_hours=0.0, funded=True):
        swap = self.engine.create_maker_swap(MARS_SAT, BTC_SAT, MARS_H)
        swap.created_at = time.time() - age_hours * 3600
        if funded:
            swap.mars_funding_txid = '00' * 32
        return swap

    def test_maker_locks_for_the_maker_timelock(self):
        swap = self.maker_swap()
        self.assertEqual(MARS_H + MARS_MAKER_TIMELOCK_BLOCKS, swap.mars_locktime)
        self.assertEqual(480, MARS_MAKER_TIMELOCK_BLOCKS)
        self.assertEqual(234, MARS_TIMELOCK_BLOCKS)   # older makers; takers now refuse it

    def test_funded_maker_swap_is_not_expired_before_its_refund_height(self):
        # 10 hours old: past the old 8-hour cutoff, but the MARS refund is
        # still closed, so the maker must keep working on the swap.
        swap = self.maker_swap(age_hours=10)
        self.network.height = swap.mars_locktime - 1
        self.assertFalse(self.worker._is_expired(swap))

    def test_funded_maker_swap_expires_at_its_refund_height(self):
        swap = self.maker_swap(age_hours=1)
        self.network.height = swap.mars_locktime
        self.assertTrue(self.worker._is_expired(swap))

    def test_swap_locked_by_an_older_version_expires_at_its_own_height(self):
        swap = self.maker_swap(age_hours=9)
        swap.mars_locktime = MARS_H + MARS_TIMELOCK_BLOCKS
        self.network.height = MARS_H + MARS_TIMELOCK_BLOCKS - 1
        self.assertFalse(self.worker._is_expired(swap))
        self.network.height = MARS_H + MARS_TIMELOCK_BLOCKS
        self.assertTrue(self.worker._is_expired(swap))

    def test_funded_maker_swap_without_a_height_is_not_expired(self):
        swap = self.maker_swap(age_hours=30)
        self.network.height = 0
        self.assertFalse(self.worker._is_expired(swap))

    def test_unaccepted_offer_and_taker_swap_keep_the_wall_clock_cutoff(self):
        self.assertFalse(self.worker._is_expired(self.maker_swap(age_hours=7, funded=False)))
        self.assertTrue(self.worker._is_expired(self.maker_swap(age_hours=9, funded=False)))
        taker = SimpleNamespace(role=SwapRole.TAKER.value, mars_funding_txid='00' * 32,
                                mars_locktime=MARS_H + MARS_MAKER_TIMELOCK_BLOCKS,
                                created_at=time.time() - 9 * 3600)
        self.assertTrue(self.worker._is_expired(taker))


class TestMakerChecksTheBitcoinContract(ElectrumTestCase):

    def setUp(self):
        super().setUp()
        _, self.hash160 = generate_preimage()
        _, self.maker = generate_keypair()
        _, self.taker = generate_keypair()
        self.swap = SimpleNamespace(payment_hash160=self.hash160.hex(), my_pubkey=self.maker.hex())

    def acceptance(self, **changes):
        from electrum_mars.atomic_swap_htlc import create_htlc_script, htlc_to_p2wsh_address
        script = create_htlc_script(payment_hash160=self.hash160, recipient_pubkey=self.maker,
                                    sender_pubkey=self.taker, locktime=BTC_H + BTC_TIMELOCK_BLOCKS)
        base = {'taker_pubkey': self.taker.hex(), 'btc_locktime': BTC_H + BTC_TIMELOCK_BLOCKS,
                'btc_htlc_address': htlc_to_p2wsh_address(script, Chain.BTC)}
        base.update(changes)
        return base

    def test_the_expected_contract_passes(self):
        self.assertIsNone(SwapWorker._btc_contract_problem(self.swap, self.acceptance()))

    def test_a_different_contract_is_refused(self):
        # The address was made for one refund time; the acceptance claims another.
        problem = SwapWorker._btc_contract_problem(self.swap, self.acceptance(btc_locktime=BTC_H + BTC_TIMELOCK_BLOCKS + 1))
        self.assertIn('different Bitcoin contract', problem)

    def test_a_missing_contract_is_refused(self):
        for bad in (None, '', 5):
            self.assertIsNotNone(SwapWorker._btc_contract_problem(self.swap, self.acceptance(btc_htlc_address=bad)))

    def test_garbage_is_refused_not_raised(self):
        self.assertIsNotNone(SwapWorker._btc_contract_problem(self.swap, self.acceptance(taker_pubkey='zz')))
        self.assertIsNotNone(SwapWorker._btc_contract_problem(self.swap, self.acceptance(btc_locktime='soon')))


# ---------------------------------------------------------------- refund times are block heights

class TestLocktimeIsAHeight(ElectrumTestCase):
    """A locktime of 500,000,000 or more is a Unix time, not a block height.
    500,000,001 is a moment in 1985: that refund is open at once."""

    def test_mars_timestamp_is_refused(self):
        problem = safety.refund_order_problem(500_000_001, MARS_H, BTC_H + BTC_TIMELOCK_BLOCKS, BTC_H)
        self.assertIn('not a block height', problem)

    def test_mars_refund_more_than_1000_blocks_away_is_refused(self):
        self.assertIsNone(safety.refund_order_problem(
            MARS_H + 1000, MARS_H, BTC_H + BTC_TIMELOCK_BLOCKS, BTC_H))
        self.assertIn('blocks away', safety.refund_order_problem(
            MARS_H + 1001, MARS_H, BTC_H + BTC_TIMELOCK_BLOCKS, BTC_H))

    def test_mars_refund_already_open_is_refused(self):
        for locktime in (MARS_H, MARS_H - 1, 1):
            self.assertIn('already open', safety.refund_order_problem(
                locktime, MARS_H, BTC_H + BTC_TIMELOCK_BLOCKS, BTC_H), locktime)

    def test_btc_timestamp_is_refused(self):
        self.assertIn('not a block height', safety.refund_order_problem(
            MARS_H + MARS_MAKER_TIMELOCK_BLOCKS, MARS_H, 500_000_001, BTC_H))
        self.assertIn('not a block height', safety.btc_window_problem(500_000_001, BTC_H))

    def test_btc_refund_bounds(self):
        self.assertIsNone(safety.btc_window_problem(BTC_H + 2 * BTC_TIMELOCK_BLOCKS, BTC_H))
        self.assertIn('blocks away', safety.btc_window_problem(BTC_H + 2 * BTC_TIMELOCK_BLOCKS + 1, BTC_H))
        self.assertIn('already open', safety.btc_window_problem(BTC_H, BTC_H))

    def test_values_that_are_not_integers_are_refused_not_raised(self):
        for bad in ('3000480', 3000480.0, True, None, -5):
            self.assertIsNotNone(safety.refund_order_problem(
                bad, MARS_H, BTC_H + BTC_TIMELOCK_BLOCKS, BTC_H), bad)
            self.assertIsNotNone(safety.refund_order_problem(
                MARS_H + MARS_MAKER_TIMELOCK_BLOCKS, MARS_H, bad, BTC_H), bad)

    def test_maker_refuses_a_timestamp_btc_refund(self):
        swap = SimpleNamespace(mars_locktime=MARS_H + MARS_MAKER_TIMELOCK_BLOCKS)
        self.assertIsNotNone(SwapWorker._acceptance_problem(
            swap, {'btc_locktime': 500_000_001}, BTC_H, MARS_H))


class TestTakerRefusesTimestampLocks(TakerHarness):
    """The whole taker check, with an offer whose MARS refund is a timestamp."""

    def test_timestamp_offer_fails_before_payment(self):
        swap = self.new_swap(mars_locktime=500_000_001)
        self.lock_mars(swap)
        swap = self.verify(swap)
        self.assertFalse(swap.mars_verified)
        self.assertEqual(swap.state, SwapState.FAILED.value)
        self.assertIn('not a block height', swap.error_msg)

    def test_far_future_offer_fails_before_payment(self):
        swap = self.new_swap(mars_locktime=MARS_H + 5000)
        self.lock_mars(swap)
        swap = self.verify(swap)
        self.assertFalse(swap.mars_verified)
        self.assertEqual(swap.state, SwapState.FAILED.value)


# ---------------------------------------------------------------- secrets of any size

class FakeBtcChain:
    """mempool.space as seen by the buyer: one transaction spends the BTC lock."""

    def __init__(self, address, raw_hex):
        self.address, self.raw_hex = address, raw_hex

    async def get_address_txs(self, address):
        return [{'txid': 'cc' * 32, 'vin': [{'prevout': {'scriptpubkey_address': self.address}}]}]

    async def get_tx_hex(self, txid):
        return self.raw_hex


class TestSecretsOfAnySize(ElectrumTestCase):
    """The lock script hashes whatever it is given and does not check its
    size. A seller who made the swap hash from a 33-byte secret can claim the
    BTC with it; the buyer must recognise that secret to claim the MARS."""

    def setUp(self):
        super().setUp()
        self.maker_priv, self.maker = generate_keypair()
        _, self.taker = generate_keypair()

    def btc_claim(self, secret):
        """The seller's claim of the BTC lock; returns (raw tx, lock address)."""
        from electrum_mars.atomic_swap_htlc import create_claim_tx
        script = create_htlc_script(hash_160(secret), recipient_pubkey=self.maker,
                                    sender_pubkey=self.taker, locktime=BTC_H + BTC_TIMELOCK_BLOCKS)
        address = htlc_to_p2wsh_address(script, Chain.BTC)
        tx = create_claim_tx('11' * 32, 0, 50_000, script, secret, self.maker_priv,
                             address, fee_sat=1_000, destination_is_btc=True)
        return tx.serialize(), address

    def test_33_byte_secret_is_found(self):
        from electrum_mars.atomic_swap_htlc import extract_preimage_from_witness
        secret = bytes(range(33))
        raw, _ = self.btc_claim(secret)
        self.assertEqual(extract_preimage_from_witness(raw, hash_160(secret)), secret)
        self.assertEqual(extract_preimage_from_witness(raw, hash_160(secret).hex()), secret)
        self.assertEqual(extract_preimage_from_witness(raw), secret)   # hash read from the script

    def test_secret_sizes_up_to_520_bytes(self):
        from electrum_mars.atomic_swap_htlc import extract_preimage_from_witness
        for size in (1, 20, 31, 32, 64, 520):
            secret = bytes([size % 256]) * size
            raw, _ = self.btc_claim(secret)
            self.assertEqual(extract_preimage_from_witness(raw, hash_160(secret)), secret, size)

    def test_a_secret_for_another_hash_is_ignored(self):
        from electrum_mars.atomic_swap_htlc import extract_preimage_from_witness
        raw, _ = self.btc_claim(bytes(32))
        self.assertIsNone(extract_preimage_from_witness(raw, hash_160(b'other')))

    def test_claim_refuses_a_secret_that_does_not_open_the_lock(self):
        from electrum_mars.atomic_swap_htlc import create_claim_tx
        script = create_htlc_script(hash_160(bytes(32)), recipient_pubkey=self.maker,
                                    sender_pubkey=self.taker, locktime=BTC_H + BTC_TIMELOCK_BLOCKS)
        address = htlc_to_p2wsh_address(script, Chain.MARS)
        for wrong in (bytes(33), b'\x01' * 32, bytes(521)):
            with self.assertRaises(ValueError):
                create_claim_tx('11' * 32, 0, MARS_SAT, script, wrong, self.maker_priv, address)

    def test_buyer_worker_finds_a_33_byte_secret(self):
        secret = b'\x07' * 33
        raw, address = self.btc_claim(secret)
        engine = SimpleNamespace(btc_monitor=FakeBtcChain(address, raw))
        swap = SimpleNamespace(btc_htlc_address=address, payment_hash160=hash_160(secret).hex())
        found = asyncio.run_coroutine_threadsafe(
            SwapWorker(engine)._check_for_preimage(swap), self.asyncio_loop).result(10)
        self.assertEqual(found, secret)

    def test_monitor_finds_a_33_byte_secret(self):
        from electrum_mars.btc_monitor import BtcMonitor
        secret = b'\x08' * 33
        raw, address = self.btc_claim(secret)
        monitor = BtcMonitor()
        chain = FakeBtcChain(address, raw)
        monitor.get_address_txs, monitor.get_tx_hex = chain.get_address_txs, chain.get_tx_hex
        found = asyncio.run_coroutine_threadsafe(
            monitor.wait_for_preimage_reveal(address, payment_hash160=hash_160(secret).hex(),
                                             poll_interval=0.01, timeout=1),
            self.asyncio_loop).result(10)
        self.assertEqual(found, secret)


# ---------------------------------------------------------------- sign the amount that is locked

def _signed_for(raw_hex: str, value: int, witness_script: bytes, pubkey: bytes) -> bool:
    """True if the first input's signature commits to an input worth ``value``.
    A signature over any other amount is invalid on chain."""
    from electrum_mars.atomic_swap_htlc import _parse_witness
    from electrum_mars.ecc import ECPubkey, sig_string_from_der_sig
    from electrum_mars.transaction import PartialTransaction, Transaction
    from electrum_mars.util import bfh
    tx = Transaction(raw_hex)
    sig = _parse_witness(tx.inputs()[0].witness)[0]
    ptx = PartialTransaction.from_tx(tx)
    txin = ptx.inputs()[0]
    txin._trusted_value_sats = value
    txin.script_type = 'p2wsh'
    txin.witness_script = witness_script
    pre_hash = sha256d(bfh(ptx.serialize_preimage(0)))
    return ECPubkey(pubkey).verify_message_hash(sig_string_from_der_sig(sig[:-1]), pre_hash)


def _btc_address() -> str:
    _, pub = generate_keypair()
    return htlc_to_p2wsh_address(create_htlc_script(bytes(20), pub, pub, 1), Chain.BTC)


def _mars_wallet():
    _, pub = generate_keypair()
    address = htlc_to_p2wsh_address(create_htlc_script(bytes(20), pub, pub, 1), Chain.MARS)
    return SimpleNamespace(get_receiving_address=lambda: address)


from electrum_mars.btc_monitor import BtcMonitor   # noqa: E402


class FakeMempool(BtcMonitor):
    """The real BtcMonitor logic over canned mempool.space answers."""

    def __init__(self, height=BTC_H, utxos=(), txs=None, fee_rate=2, preimage=None):
        super().__init__()
        self.height, self.utxos, self.txs = height, list(utxos), txs or {}
        self.fee_rate, self.preimage, self.broadcast = fee_rate, preimage, []

    async def get_block_height(self):
        return self.height

    async def get_address_utxos(self, address):
        return list(self.utxos)

    async def get_tx(self, txid):
        return self.txs.get(txid)

    async def get_fee_rate(self):
        return self.fee_rate

    async def broadcast_tx(self, tx_hex):
        self.broadcast.append(tx_hex)
        return 'ee' * 32

    async def wait_for_preimage_reveal(self, htlc_address, poll_interval=30.0, timeout=7200.0,
                                       payment_hash160=None):
        return self.preimage


class TestBuyerClaimsWhatIsLocked(TakerHarness):
    """The lock check accepts any output of at least the agreed amount, so the
    claim must sign the amount actually locked: a lock funded with one zubrin
    more would otherwise make the buyer's claim invalid."""

    def setUp(self):
        super().setUp()
        self.preimage, self.hash160 = generate_preimage()
        self.engine.wallet = _mars_wallet()

    def locked_swap(self, value):
        swap = self.new_swap()
        self.lock_mars(swap, value=value)
        swap = self.verify(swap)
        self.assertTrue(swap.mars_verified)
        return swap

    def worker_claim(self, swap):
        swap = self.engine.get_swap(swap.swap_id)
        self.run_coro(SwapWorker(self.engine)._claim_mars_now(swap, self.preimage))
        return self.engine.network.broadcast[-1]

    def assert_claim_spends(self, tx, swap, value):
        self.assertTrue(_signed_for(tx.serialize(), value, bytes.fromhex(swap.mars_htlc_script),
                                    bytes.fromhex(swap.my_pubkey)))
        self.assertEqual(tx.outputs()[0].value, value - 100_000)

    def test_verification_records_the_locked_value(self):
        swap = self.locked_swap(MARS_SAT + 1)
        self.assertEqual(swap.mars_funding_value, MARS_SAT + 1)

    def test_the_value_comes_from_the_transaction_not_the_server(self):
        swap = self.new_swap()
        self.lock_mars(swap, value=MARS_SAT + 5)
        self.engine.network.interface.session.unspent[0]['value'] = MARS_SAT
        swap = self.verify(swap)
        self.assertEqual(swap.mars_funding_value, MARS_SAT + 5)

    def test_claim_signs_the_locked_value(self):
        swap = self.locked_swap(MARS_SAT + 1)
        self.assert_claim_spends(self.worker_claim(swap), swap, MARS_SAT + 1)

    def test_exact_lock_still_claims(self):
        swap = self.locked_swap(MARS_SAT)
        self.assert_claim_spends(self.worker_claim(swap), swap, MARS_SAT)

    def test_swap_verified_by_an_older_version_reads_the_value_from_the_chain(self):
        swap = self.locked_swap(MARS_SAT + 9)
        swap.mars_funding_value = 0
        self.engine.db.save(swap)
        self.assert_claim_spends(self.worker_claim(swap), swap, MARS_SAT + 9)

    def test_older_unverified_swap_does_not_reuse_a_stale_value(self):
        swap = self.new_swap()
        self.lock_mars(swap, value=MARS_SAT + 4)
        swap.mars_funding_txid, swap.mars_funding_vout = 'ff' * 32, 0
        swap.mars_funding_value = MARS_SAT + 99   # read for another output earlier
        self.engine.db.save(swap)
        swap = self.engine.get_swap(swap.swap_id)
        tx = self.worker_claim(swap)
        swap = self.engine.get_swap(swap.swap_id)
        self.assertNotEqual(swap.mars_funding_txid, 'ff' * 32)
        self.assert_claim_spends(tx, swap, MARS_SAT + 4)

    def test_no_claim_while_the_value_is_unknown(self):
        swap = self.locked_swap(MARS_SAT + 9)
        swap.mars_funding_value = 0
        self.engine.db.save(swap)
        self.engine.network.txs.clear()
        swap = self.engine.get_swap(swap.swap_id)
        with self.assertRaises(KeyError):   # the fake network has no such transaction
            self.run_coro(self.engine.network.get_transaction(swap.mars_funding_txid))
        self.run_coro(SwapWorker(self.engine)._claim_mars_now(swap, self.preimage))
        self.assertEqual(self.engine.network.broadcast, [])

    def test_engine_claim_signs_the_locked_value(self):
        swap = self.locked_swap(MARS_SAT + 2)
        swap.state = SwapState.BTC_LOCKED.value
        self.engine.db.save(swap)
        self.engine.btc_monitor = FakeMempool(preimage=self.preimage)
        self.run_coro(self.engine.wait_for_preimage_and_claim_mars(swap.swap_id))
        self.assert_claim_spends(self.engine.network.broadcast[-1], swap, MARS_SAT + 2)


class TestSellerAndRefundsSpendWhatIsLocked(ElectrumTestCase):

    def setUp(self):
        super().setUp()
        self.network = FakeNetwork(MARS_H)
        self.engine = SwapEngine(_mars_wallet(), self.network, self.electrum_path)
        self.taker_priv, self.taker = generate_keypair()

    def run_coro(self, coro):
        return asyncio.run_coroutine_threadsafe(coro, self.asyncio_loop).result(10)

    def maker_swap(self):
        """A maker swap with MARS locked and the buyer's BTC contract recorded."""
        swap = self.engine.create_maker_swap(MARS_SAT, BTC_SAT, MARS_H, btc_receive_address=_btc_address())
        self.engine.set_peer_info(swap.swap_id, self.taker.hex())
        swap = self.engine.get_swap(swap.swap_id)
        script = create_htlc_script(bytes.fromhex(swap.payment_hash160),
                                    recipient_pubkey=bytes.fromhex(swap.my_pubkey),
                                    sender_pubkey=self.taker, locktime=BTC_H + BTC_TIMELOCK_BLOCKS)
        swap.btc_htlc_script = script.hex()
        swap.btc_htlc_address = htlc_to_p2wsh_address(script, Chain.BTC)
        swap.btc_locktime = BTC_H + BTC_TIMELOCK_BLOCKS
        swap.mars_funding_txid, swap.mars_funding_vout = '00' * 32, 0
        swap.state = SwapState.MARS_LOCKED.value
        self.engine.db.save(swap)
        return swap

    def utxo(self, value, confirmed=True, txid='dd' * 32, vout=1):
        return {'txid': txid, 'vout': vout, 'value': value,
                'status': {'confirmed': confirmed, 'block_height': BTC_H}}

    def test_seller_records_and_claims_the_locked_btc(self):
        swap = self.maker_swap()
        self.engine.btc_monitor = FakeMempool(utxos=[self.utxo(BTC_SAT + 1000)])
        self.run_coro(SwapWorker(self.engine)._advance_maker(swap))
        swap = self.engine.get_swap(swap.swap_id)
        self.assertEqual(swap.state, SwapState.BTC_LOCKED.value)
        self.assertEqual(swap.btc_funding_value, BTC_SAT + 1000)
        raw = self.run_coro(self.engine.claim_btc(swap.swap_id))
        self.assertTrue(_signed_for(raw, BTC_SAT + 1000, bytes.fromhex(swap.btc_htlc_script),
                                    bytes.fromhex(swap.my_pubkey)))

    def test_seller_swap_from_an_older_version_reads_the_value(self):
        swap = self.maker_swap()
        swap.btc_funding_txid, swap.btc_funding_vout = 'dd' * 32, 1
        swap.state = SwapState.BTC_LOCKED.value
        self.engine.db.save(swap)
        self.engine.btc_monitor = FakeMempool(txs={'dd' * 32: {'vout': [
            {'value': 1, 'scriptpubkey_address': 'bc1qother'},
            {'value': BTC_SAT + 77, 'scriptpubkey_address': swap.btc_htlc_address}]}})
        raw = self.run_coro(self.engine.claim_btc(swap.swap_id))
        self.assertTrue(_signed_for(raw, BTC_SAT + 77, bytes.fromhex(swap.btc_htlc_script),
                                    bytes.fromhex(swap.my_pubkey)))

    def test_maker_refund_signs_the_locked_value(self):
        swap = self.maker_swap()
        swap.mars_funding_value = MARS_SAT + 3
        self.engine.db.save(swap)
        self.run_coro(self.engine.refund_mars_htlc(swap.swap_id))
        tx = self.network.broadcast[-1]
        self.assertTrue(_signed_for(tx.serialize(), MARS_SAT + 3, bytes.fromhex(swap.mars_htlc_script),
                                    bytes.fromhex(swap.my_pubkey)))

    def taker_swap(self):
        _, hash160 = generate_preimage()
        _, maker = generate_keypair()
        swap = self.engine.create_taker_swap(
            mars_amount_sat=MARS_SAT, btc_amount_sat=BTC_SAT, payment_hash160=hash160.hex(),
            peer_pubkey=maker.hex(), mars_htlc_address='', mars_htlc_script='',
            mars_locktime=MARS_H + MARS_MAKER_TIMELOCK_BLOCKS, current_btc_height=BTC_H)
        return swap

    def test_buyer_records_what_it_paid(self):
        swap = self.taker_swap()
        swap.mars_verified = True
        self.engine.db.save(swap)
        self.engine.btc_monitor = FakeMempool(utxos=[self.utxo(BTC_SAT + 5, confirmed=False)])
        self.run_coro(SwapWorker(self.engine)._advance_taker(swap))
        swap = self.engine.get_swap(swap.swap_id)
        self.assertEqual((swap.state, swap.btc_funding_value), (SwapState.BTC_LOCKED.value, BTC_SAT + 5))

    def test_buyer_refund_signs_the_locked_value(self):
        swap = self.taker_swap()
        swap.btc_funding_txid, swap.btc_funding_vout, swap.btc_funding_value = 'dd' * 32, 1, BTC_SAT + 5
        self.engine.db.save(swap)
        self.engine.btc_monitor = FakeMempool(height=swap.btc_locktime)
        self.run_coro(self.engine.refund_btc_htlc(swap.swap_id, _btc_address()))
        raw = self.engine.btc_monitor.broadcast[-1]
        self.assertTrue(_signed_for(raw, BTC_SAT + 5, bytes.fromhex(swap.btc_htlc_script),
                                    bytes.fromhex(swap.my_pubkey)))

    def test_buyer_can_refund_a_payment_short_of_the_agreed_amount(self):
        # The buyer's wallet took its fee out of the amount; the swap never
        # started, but the BTC sits in the lock and must come back.
        swap = self.taker_swap()
        self.engine.btc_monitor = FakeMempool(height=swap.btc_locktime, utxos=[
            self.utxo(600, txid='aa' * 32, vout=0), self.utxo(BTC_SAT - 300)])
        self.run_coro(self.engine.refund_btc_htlc(swap.swap_id, _btc_address()))
        raw = self.engine.btc_monitor.broadcast[-1]
        self.assertTrue(_signed_for(raw, BTC_SAT - 300, bytes.fromhex(swap.btc_htlc_script),
                                    bytes.fromhex(swap.my_pubkey)))


# ---------------------------------------------------------------- confirmations by swap size

COIN = 10**8


class TestConfirmationsBySize(ElectrumTestCase):

    def test_the_table(self):
        need = safety.mars_confirmations_needed
        self.assertEqual(need(1 * COIN), 2)
        self.assertEqual(need(1_000 * COIN), 2)
        self.assertEqual(need(1_000 * COIN + 1), 6)
        self.assertEqual(need(10_000 * COIN), 6)
        self.assertEqual(need(10_000 * COIN + 1), 12)
        self.assertEqual(need(1_000_000 * COIN), 12)

    def test_an_amount_that_is_not_a_number_needs_the_most(self):
        for bad in (None, '100', 0, -1, True, 1e12):
            self.assertEqual(safety.mars_confirmations_needed(bad), 12, bad)

    def test_the_longest_wait_fits_inside_a_fresh_offer_margin(self):
        # A fresh 480-block lock has about 128 blocks of slack before the
        # refund-order check refuses it; the longest wait must be far less.
        slack = MARS_MAKER_TIMELOCK_BLOCKS - 352
        self.assertLess(max(c for _, c in safety.MARS_CONFIRMATIONS_BY_SIZE), slack / 4)


class TestLargeSwapsWaitLonger(TakerHarness):

    def lock_at_depth(self, amount, depth):
        swap = self.new_swap(mars_amount_sat=amount)
        self.lock_mars(swap, value=amount, height=MARS_H - depth + 1)
        return self.verify(swap)

    def test_small_swap_pays_after_two(self):
        self.assertTrue(self.lock_at_depth(1_000 * COIN, 2).mars_verified)

    def test_medium_swap_waits_for_six(self):
        swap = self.lock_at_depth(5_000 * COIN, 5)
        self.assertFalse(swap.mars_verified)
        self.assertIn('(5/6)', swap.verify_status)
        self.assertTrue(self.lock_at_depth(5_000 * COIN, 6).mars_verified)

    def test_large_swap_waits_for_twelve(self):
        swap = self.lock_at_depth(50_000 * COIN, 11)
        self.assertFalse(swap.mars_verified)
        self.assertIn('(11/12)', swap.verify_status)
        self.assertTrue(self.lock_at_depth(50_000 * COIN, 12).mars_verified)


# ---------------------------------------------------------------- Auto-Maker prices and daily limit

from electrum_mars.plugins.atomic_swap import automaker as automaker_module   # noqa: E402
from electrum_mars.plugins.atomic_swap.automaker import AutoMaker   # noqa: E402
from electrum_mars.plugins.atomic_swap.orderbook import OrderBook, SwapOffer   # noqa: E402


class FakeResponse:
    def __init__(self, status, body):
        self.status, self.body = status, body

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def json(self, content_type=None):
        return self.body


class FakeHttp:
    """Stands in for aiohttp.ClientSession: canned answers per URL, and a
    record of the keyword arguments of every GET."""

    def __init__(self, answers):
        self.answers, self.calls = answers, []

    def __call__(self, *args, **kwargs):
        return self

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        return FakeResponse(*self.answers.get(url, (500, None)))


def _mars_price(usd):
    return {'data': {'154': {'quote': {'USD': {'price': usd}}}}}


class AutoMakerHarness(ElectrumTestCase):

    def setUp(self):
        super().setUp()
        import aiohttp
        self.wallet = SimpleNamespace(get_balance=lambda: (100_000 * COIN, 0, 0),
                                      get_receiving_address=lambda: 'maker-address')
        self.engine = SwapEngine(self.wallet, None, self.electrum_path)
        self.orderbook = OrderBook()
        self.automaker = AutoMaker(self.engine, self.orderbook, self.electrum_path)
        self.automaker.config.enabled = True
        self.automaker.config.btc_receive_address = _btc_address()
        self.automaker.config.daily_limit_mars_sat = 1_000 * COIN
        self.automaker.save_config()
        self.http = FakeHttp({automaker_module.PRICE_API_URL: (200, _mars_price(0.06)),
                              automaker_module.BTC_PRICE_API_URL: (200, {'USD': 58_000})})
        self.real_aiohttp = automaker_module.aiohttp
        automaker_module.aiohttp = SimpleNamespace(ClientSession=self.http,
                                                   ClientTimeout=aiohttp.ClientTimeout)

    def tearDown(self):
        automaker_module.aiohttp = self.real_aiohttp
        super().tearDown()

    def run_coro(self, coro):
        return asyncio.run_coroutine_threadsafe(coro, self.asyncio_loop).result(10)


class TestAutoMakerPrices(AutoMakerHarness):

    def test_prices_are_fetched_with_verified_tls(self):
        import ssl
        prices = self.run_coro(self.automaker.fetch_market_price())
        self.assertAlmostEqual(prices['mars_btc'], 0.06 / 58_000)
        self.assertEqual(len(self.http.calls), 2)
        for url, kwargs in self.http.calls:
            context = kwargs.get('ssl')
            self.assertIsInstance(context, ssl.SSLContext, url)
            self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED, url)
            self.assertTrue(context.check_hostname, url)

    def test_no_btc_price_means_no_price(self):
        for answer in ((500, None), (200, {'EUR': 50_000}), (200, {'USD': 0}),
                       (200, {'USD': 'lots'}), (200, ['USD'])):
            self.http.answers[automaker_module.BTC_PRICE_API_URL] = answer
            self.assertIsNone(self.run_coro(self.automaker.fetch_market_price()), answer)

    def test_no_mars_price_means_no_price(self):
        for answer in ((500, None), (200, _mars_price(0)), (200, _mars_price(float('nan'))),
                       (200, {'data': {}})):
            self.http.answers[automaker_module.PRICE_API_URL] = answer
            self.assertIsNone(self.run_coro(self.automaker.fetch_market_price()), answer)

    def test_no_offers_without_a_btc_price(self):
        self.http.answers[automaker_module.BTC_PRICE_API_URL] = (503, None)
        self.run_coro(self.automaker.create_offers())
        self.assertEqual(self.orderbook.get_my_offers(), [])
        self.assertEqual(self.engine.get_all_swaps(), [])

    def test_offers_are_posted_and_marked_as_auto_maker(self):
        self.run_coro(self.automaker.create_offers())
        swaps = self.engine.get_all_swaps()
        self.assertTrue(swaps)
        self.assertTrue(all(s.auto_maker for s in swaps))
        self.assertLessEqual(sum(s.mars_amount_sat for s in swaps), 1_000 * COIN)


class TestAutoMakerDailyLimit(AutoMakerHarness):

    def swap(self, mars, auto_maker=True):
        return SimpleNamespace(swap_id=os.urandom(8).hex(), mars_amount_sat=mars * COIN,
                               auto_maker=auto_maker)

    def test_locks_count_against_the_limit(self):
        first = self.swap(600)
        self.assertTrue(self.automaker.allow_lock(first))
        self.assertTrue(self.automaker.allow_lock(first))   # a retry counts once
        self.assertEqual(self.automaker.stats.today_mars_sold_sat, 600 * COIN)
        self.assertFalse(self.automaker.allow_lock(self.swap(600)))
        self.assertTrue(self.automaker.allow_lock(self.swap(400)))
        self.assertEqual(self.automaker.get_remaining_daily_limit_sat(), 0)
        self.assertTrue(self.automaker.allow_lock(self.swap(5_000, auto_maker=False)))
        self.assertEqual(self.automaker.stats.today_mars_sold_sat, 1_000 * COIN)

    def test_offers_shrink_as_the_day_fills(self):
        self.automaker.allow_lock(self.swap(700))
        self.assertEqual(self.automaker.get_remaining_daily_limit_sat(), 300 * COIN)
        self.assertLessEqual(sum(self.automaker.calculate_offer_sizes()), 300 * COIN)

    def test_the_count_survives_a_restart_and_resets_the_next_day(self):
        self.automaker.allow_lock(self.swap(700))
        again = AutoMaker(self.engine, self.orderbook, self.electrum_path)
        self.assertEqual(again.stats.today_mars_sold_sat, 700 * COIN)
        again.stats.today_date = '2000-01-01'
        self.assertEqual(again.get_remaining_daily_limit_sat(), 1_000 * COIN)
        self.assertEqual(again.stats.today_swap_ids, [])

    def test_offers_are_withdrawn_when_the_day_is_full(self):
        self.automaker.allow_lock(self.swap(1_000))
        old = SwapOffer(offer_id='ab' * 16, mars_amount_sat=300 * COIN, btc_amount_sat=30_000,
                        rate=0.0000001, maker_pubkey='02' + '11' * 32, payment_hash160='22' * 20,
                        mars_htlc_address='', mars_htlc_script='', mars_locktime=MARS_H + 480,
                        expires_at=time.time() + 600)
        self.orderbook.add_my_offer(old)
        self.run_coro(self.automaker.create_offers())
        self.assertEqual(self.orderbook.get_my_offers(), [])

    def accepted_maker_swap(self, mars):
        swap = self.engine.create_maker_swap(mars * COIN, BTC_SAT, MARS_H,
                                             btc_receive_address=_btc_address(), auto_maker=True)
        _, taker = generate_keypair()
        self.engine.set_peer_info(swap.swap_id, taker.hex())
        swap = self.engine.get_swap(swap.swap_id)
        swap.btc_htlc_address, swap.btc_locktime = _btc_address(), BTC_H + BTC_TIMELOCK_BLOCKS
        self.engine.db.save(swap)
        return swap

    def test_the_worker_does_not_lock_past_the_limit(self):
        funded = []

        async def fund(swap_id, password=None):
            funded.append(swap_id)
        self.engine.fund_mars_htlc = fund
        worker = SwapWorker(self.engine, lock_guard=self.automaker.allow_lock)
        first, second = self.accepted_maker_swap(800), self.accepted_maker_swap(800)
        self.run_coro(worker._advance_maker(first))
        self.run_coro(worker._advance_maker(second))
        self.assertEqual(funded, [first.swap_id])
        refused = self.engine.get_swap(second.swap_id)
        self.assertEqual(refused.state, SwapState.FAILED.value)
        self.assertIn('daily limit', refused.error_msg)


# ---------------------------------------------------------------- maker claim margin

class TestMakerClaimsOnlyWithMargin(ElectrumTestCase):

    def claims_at(self, blocks_left):
        claimed = []

        async def claim_btc(swap_id):
            claimed.append(swap_id)
        engine = SimpleNamespace(btc_monitor=FakeBtc(height=BTC_H + BTC_TIMELOCK_BLOCKS - blocks_left),
                                 claim_btc=claim_btc)
        swap = SimpleNamespace(swap_id='aa' * 16, state=SwapState.BTC_LOCKED.value,
                               btc_claim_txid=None, btc_locktime=BTC_H + BTC_TIMELOCK_BLOCKS)
        asyncio.run_coroutine_threadsafe(
            SwapWorker(engine)._advance_maker(swap), self.asyncio_loop).result(10)
        return bool(claimed)

    def test_claims_with_12_blocks_left(self):
        self.assertTrue(self.claims_at(12))
        self.assertTrue(self.claims_at(20))

    def test_lets_the_swap_unwind_with_fewer(self):
        for left in (11, 6, 3, 0):
            self.assertFalse(self.claims_at(left), left)


# ---------------------------------------------------------------- buyer's pay window

class TestBuyerPaysOnlyWith16BlocksLeft(TakerHarness):
    """The maker claims only with 12 blocks to spare and refuses acceptances
    with fewer than 16 left. A buyer paying later would only see the swap
    unwind and wait hours for a refund."""

    def test_constants_agree_with_the_maker(self):
        self.assertEqual(safety.BUYER_PAY_MIN_BLOCKS, 16)
        self.assertGreater(safety.BUYER_PAY_MIN_BLOCKS, safety.MAKER_CLAIM_MARGIN_BLOCKS)
        self.assertLess(safety.BUYER_PAY_MIN_BLOCKS, BTC_TIMELOCK_BLOCKS)

    def test_no_address_with_15_blocks_left(self):
        swap = self.new_swap()
        self.lock_mars(swap)
        self.engine.btc_monitor = FakeBtc(height=swap.btc_locktime - 15)
        swap = self.verify(swap)
        self.assertFalse(swap.mars_verified)
        self.assertEqual(swap.state, SwapState.FAILED.value)
        self.assertIn('need 16', swap.error_msg)

    def test_address_with_16_blocks_left(self):
        swap = self.new_swap()
        self.lock_mars(swap)
        self.engine.btc_monitor = FakeBtc(height=swap.btc_locktime - 16)
        self.assertTrue(self.verify(swap).mars_verified)

    def test_address_withdrawn_when_the_window_closes(self):
        swap = self.new_swap()
        self.lock_mars(swap)
        swap = self.verify(swap)
        self.assertTrue(swap.mars_verified)
        worker = SwapWorker(self.engine)
        self.engine.btc_monitor = FakeBtc(height=swap.btc_locktime - 16)
        self.run_coro(worker._advance_taker(self.engine.get_swap(swap.swap_id)))
        self.assertEqual(self.engine.get_swap(swap.swap_id).state, SwapState.CREATED.value)
        self.engine.btc_monitor = FakeBtc(height=swap.btc_locktime - 15)
        self.run_coro(worker._advance_taker(self.engine.get_swap(swap.swap_id)))
        stopped = self.engine.get_swap(swap.swap_id)
        self.assertEqual(stopped.state, SwapState.FAILED.value)
        self.assertTrue(stopped.error_msg.startswith('Do not send BTC'))

    def test_maker_refuses_an_acceptance_with_fewer_than_16_left(self):
        swap = SimpleNamespace(mars_locktime=MARS_H + MARS_MAKER_TIMELOCK_BLOCKS)
        self.assertIsNone(SwapWorker._acceptance_problem(swap, {'btc_locktime': BTC_H + 16}, BTC_H, MARS_H))
        self.assertIsNotNone(SwapWorker._acceptance_problem(swap, {'btc_locktime': BTC_H + 15}, BTC_H, MARS_H))


# ---------------------------------------------------------------- order book: skip bad offers one by one

class FakeRelay:
    """Marscoin servers answering atomicswap.get_offers."""

    def __init__(self, *answers):
        import threading
        self.interfaces_lock = threading.Lock()
        self.interfaces = {i: SimpleNamespace(session=self._session(a)) for i, a in enumerate(answers)}

    @staticmethod
    def _session(answer):
        async def send_request(method, params, timeout=None):
            assert method == 'atomicswap.get_offers'
            return answer
        return SimpleNamespace(send_request=send_request)


def _offer(**changes):
    offer = {'offer_id': os.urandom(16).hex(), 'mars_amount_sat': MARS_SAT, 'btc_amount_sat': BTC_SAT,
             'rate': BTC_SAT / MARS_SAT, 'maker_pubkey': '02' + '11' * 32,
             'payment_hash160': '22' * 20, 'mars_htlc_address': '', 'mars_htlc_script': '',
             'mars_locktime': MARS_H + MARS_MAKER_TIMELOCK_BLOCKS, 'expires_at': time.time() + 600,
             'maker_address': 'maker', 'last_seen': time.time(), 'signature': ''}
    offer.update(changes)
    return offer


class TestOrderBookSkipsBadOffers(ElectrumTestCase):

    def fetch(self, *answers):
        book = OrderBook()
        asyncio.run_coroutine_threadsafe(
            book.fetch_from_electrumx(FakeRelay(*answers)), self.asyncio_loop).result(10)
        return book

    def test_one_malformed_offer_does_not_empty_the_book(self):
        good = [_offer(), _offer(), _offer(safety={'safe': True}, version=2)]   # unknown fields are fine
        bad = [_offer(mars_locktime=500_000_001), _offer(maker_pubkey='zz'), 'garbage', None,
               {'offer_id': 'ab' * 8}, _offer(mars_amount_sat='100')]
        book = self.fetch(good[:1] + bad + good[1:], [bad[0]], 'not a list')
        self.assertEqual({o.offer_id for o in book.get_offers()}, {o['offer_id'] for o in good})

    def test_each_malformed_field_is_refused(self):
        bad_values = {
            'offer_id': ('', 'XYZ', 'ab', 5, None),
            'maker_pubkey': ('04' + '11' * 32, '02' + '11' * 31, 'zz', None),
            'payment_hash160': ('22' * 19, '22' * 21, 'GG' * 20, None),
            'mars_amount_sat': (0, -1, '100', 1.5, True, None),
            'btc_amount_sat': (0, -1, '100', 1.5, True, None),
            'mars_locktime': (0, -1, 500_000_000, 500_000_001, '3000480', 3000480.0, True, None),
            'expires_at': ('soon', None, float('nan'), True),
            'mars_htlc_address': (5, None),
            'maker_address': (5,),
        }
        self.assertIsNotNone(SwapOffer.from_dict(_offer()))
        for field, values in bad_values.items():
            for value in values:
                self.assertIsNone(SwapOffer.from_dict(_offer(**{field: value})), (field, value))
        missing = _offer()
        del missing['payment_hash160']
        self.assertIsNone(SwapOffer.from_dict(missing))

    def test_the_rate_is_worked_out_from_the_amounts(self):
        offer = SwapOffer.from_dict(_offer(rate=1e-12))
        self.assertEqual(offer.rate, BTC_SAT / MARS_SAT)

    def test_import_skips_bad_offers(self):
        import json
        book = OrderBook()
        good = _offer()
        book.import_offers_json(json.dumps([good, _offer(mars_locktime=500_000_001), 7]))
        self.assertEqual([o.offer_id for o in book.get_offers()], [good['offer_id']])


# ---------------------------------------------------------------- offers too small to claim

class TestOffersTooSmallToSpend(ElectrumTestCase):
    """The MARS claim pays a fixed 0.001 MARS fee; BTC claims and refunds pay
    the fee rate for about 200 vbytes. What is left must not be dust."""

    def accept(self, mars=MARS_SAT, btc=BTC_SAT, fee_rate=2, locktime=MARS_H + MARS_MAKER_TIMELOCK_BLOCKS):
        return safety.accept_problem(mars, btc, locktime, MARS_H, BTC_H, fee_rate)

    def test_a_normal_offer_passes(self):
        self.assertIsNone(self.accept())

    def test_mars_that_the_claim_fee_would_eat(self):
        self.assertIn('too little MARS', self.accept(mars=100_000 + 546))
        self.assertIn('too little MARS', self.accept(mars=50_000))
        self.assertIsNone(self.accept(mars=100_000 + 547))

    def test_btc_measured_against_the_current_fee(self):
        # 30 sat/vB: a claim or refund costs 6,000 sats; 6,546 is the least that leaves no dust.
        self.assertIn('too little BTC', self.accept(btc=6_545, fee_rate=30))
        self.assertIsNone(self.accept(btc=6_546, fee_rate=30))
        self.assertIsNone(self.accept(btc=1_000, fee_rate=1))

    def test_btc_floor_when_the_fee_is_unknown(self):
        self.assertIn('too little BTC', self.accept(btc=19_999, fee_rate=None))
        self.assertIsNone(self.accept(btc=20_000, fee_rate=None))

    def test_other_problems_are_still_found(self):
        self.assertIn('not a block height', self.accept(locktime=500_000_001))
        self.assertIn('missing', safety.accept_problem(MARS_SAT, BTC_SAT, MARS_H + 480, MARS_H, None, 2))

    def test_the_order_book_drops_offers_with_nothing_to_claim(self):
        self.assertIsNone(SwapOffer.from_dict(_offer(mars_amount_sat=100_546)))
        self.assertIsNone(SwapOffer.from_dict(_offer(btc_amount_sat=546)))
        self.assertIsNotNone(SwapOffer.from_dict(_offer(mars_amount_sat=100_547, btc_amount_sat=547)))

    def test_fee_rate_lookup_can_report_unknown(self):
        monitor = BtcMonitor()

        async def nothing(path):
            return None
        monitor._get = nothing
        run = lambda coro: asyncio.run_coroutine_threadsafe(coro, self.asyncio_loop).result(10)
        self.assertIsNone(run(monitor.get_fee_rate(fallback=None)))
        self.assertEqual(run(monitor.get_fee_rate()), 10)


class TestTakerRefusesTooLittleMars(TakerHarness):

    def test_swap_whose_claim_would_be_dust_fails_before_payment(self):
        swap = self.new_swap(mars_amount_sat=100_000 + 546)
        self.lock_mars(swap, value=100_000 + 546)
        swap = self.verify(swap)
        self.assertFalse(swap.mars_verified)
        self.assertEqual(swap.state, SwapState.FAILED.value)
        self.assertIn('too little MARS', swap.error_msg)
