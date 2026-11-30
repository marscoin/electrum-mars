"""Safety checks for atomic swaps.

The two refund clocks are what keep a swap atomic:

* The taker's BTC refund opens at Bitcoin block ``btc_locktime``.
* The maker's MARS refund opens at Marscoin block ``mars_locktime``.

The maker reveals the secret when claiming the BTC, which can happen right
up to the BTC refund time. The taker then needs time to claim the MARS
before the maker could take it back. So the MARS refund must open
comfortably after the BTC refund, even if Bitcoin blocks are slow and
Marscoin blocks are fast. It also means a taker must never pay BTC until
the maker's MARS is provably locked in the lockbox the taker expects.

Everything here is a pure function so it can be tested without a network.
"""

import math
from typing import Iterable, Optional, Tuple

from electrum_mars.atomic_swap_htlc import (BTC_TIMELOCK_BLOCKS, Chain, create_htlc_script,
                                           htlc_to_p2wsh_address)
from electrum_mars.bitcoin import COIN

BTC_BLOCK_SEC = 600
MARS_BLOCK_SEC = 123
BTC_SLOW = 1.25    # assume Bitcoin blocks may come up to 25% slower than target
# Marscoin is mined in bursts. Measured over October and November 2026 the
# fastest 234 blocks took 3.25 hours (0.41 of nominal) and the fastest 360 took
# 7.3 hours (0.60). At half speed a lock needs about 352 blocks left, so the old
# 234-block maker lock is refused and the 480-block lock passes.
MARS_FAST = 0.5

MIN_REFUND_GAP_SEC = 3600       # MARS refund opens >= 1 h after the BTC refund (pessimistic)

# Confirmations the seller's MARS lock needs before the buyer pays BTC, by
# swap size. Undoing k confirmations means out-mining the whole Marscoin
# network for about k blocks. Marscoin has about 3.5 TH/s of scrypt, and
# renting that much for an hour (about 30 blocks) costs roughly $100: a few
# dollars a block. Small swaps keep a short wait; larger swaps wait longer so
# the attack costs more. The longest wait, 12 blocks (about 25 minutes at
# target), fits well inside the slack of a fresh 480-block lock. The mobile
# app uses the same table.
#
#   swap size              confirmations
#   up to 1,000 MARS             2
#   up to 10,000 MARS            6
#   above 10,000 MARS           12
MARS_CONFIRMATIONS_BY_SIZE = (
    (1_000 * COIN, 2),
    (10_000 * COIN, 6),
    (None, 12),
)
MARS_MIN_CONFIRMATIONS = MARS_CONFIRMATIONS_BY_SIZE[0][1]
# The maker claims the BTC only with at least this many Bitcoin blocks left
# before the buyer's refund opens. Claiming reveals the secret; if the claim
# were still unconfirmed when the refund opens, the buyer could refund the
# BTC and take the MARS too. 12 blocks (about 2 hours) leaves room for slow
# blocks and fee spikes; with fewer the maker lets the swap unwind.
MAKER_CLAIM_MARGIN_BLOCKS = 12

# The buyer pays BTC only with at least this many Bitcoin blocks left before
# its refund opens, and stops showing the address after that. Makers claim
# only with MAKER_CLAIM_MARGIN_BLOCKS to spare and refuse acceptances with
# fewer than 16 left; a payment made later would just unwind, and the buyer
# would wait hours for the refund. The maker's acceptance check uses it too.
BUYER_PAY_MIN_BLOCKS = 16

# Both refund clocks are absolute block heights (CHECKLOCKTIMEVERIFY). A
# locktime of 500,000,000 or more is read as a Unix time instead, and
# 500,000,001 is a moment in 1985: that refund is open at once. Refund
# heights must also lie a little above the current tip, never far beyond.
LOCKTIME_THRESHOLD = 500_000_000
MAX_MARS_LOCK_BLOCKS = 1000                     # makers lock 480 blocks
MAX_BTC_LOCK_BLOCKS = 2 * BTC_TIMELOCK_BLOCKS   # takers lock 24 blocks


def mars_confirmations_needed(mars_amount_sat: int) -> int:
    """Confirmations the MARS lock needs before the buyer pays, for a swap
    of ``mars_amount_sat`` zubrins. Anything but a positive integer needs
    the most."""
    if (not isinstance(mars_amount_sat, int) or isinstance(mars_amount_sat, bool)
            or mars_amount_sat <= 0):
        return MARS_CONFIRMATIONS_BY_SIZE[-1][1]
    for up_to, needed in MARS_CONFIRMATIONS_BY_SIZE:
        if up_to is None or mars_amount_sat <= up_to:
            return needed


# A swap must be worth spending at both ends. Claiming the MARS pays a fixed
# 0.001 MARS fee (create_claim_tx); claiming or refunding the BTC pays the
# fee rate for about 200 vbytes (claim_btc, refund_btc_htlc). What is left
# must not be dust. When the Bitcoin fee rate is unknown, BTC amounts below
# MIN_BTC_SWAP_SAT are refused.
MARS_SPEND_FEE_SAT = 100_000
BTC_SPEND_VBYTES = 200
DUST_SAT = 546
MIN_BTC_SWAP_SAT = 20_000


def _is_amount(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def mars_size_problem(mars_amount_sat) -> Optional[str]:
    """Return a reason if claiming this much MARS would leave only dust."""
    if not _is_amount(mars_amount_sat) or mars_amount_sat <= MARS_SPEND_FEE_SAT + DUST_SAT:
        return (f'too little MARS: claiming it costs {MARS_SPEND_FEE_SAT / 1e8:g} MARS '
                f'in fees and would leave nothing')
    return None


def btc_size_problem(btc_amount_sat, btc_fee_rate=None) -> Optional[str]:
    """Return a reason if claiming or refunding this much BTC would leave
    only dust at ``btc_fee_rate`` (sat/vB), or, with the rate unknown, if it
    is below MIN_BTC_SWAP_SAT."""
    if not _is_amount(btc_amount_sat):
        return 'no valid BTC amount'
    if (isinstance(btc_fee_rate, (int, float)) and not isinstance(btc_fee_rate, bool)
            and math.isfinite(btc_fee_rate) and btc_fee_rate > 0):
        need = math.ceil(btc_fee_rate * BTC_SPEND_VBYTES) + DUST_SAT
        why = f'at {btc_fee_rate:g} sat/vB'
    else:
        need, why = MIN_BTC_SWAP_SAT, 'with the Bitcoin fee unknown'
    if btc_amount_sat < need:
        return (f'too little BTC: a claim or refund of {btc_amount_sat} sats would leave '
                f'dust {why} (need at least {need} sats)')
    return None


def offer_size_problem(mars_amount_sat, btc_amount_sat, btc_fee_rate=None) -> Optional[str]:
    return mars_size_problem(mars_amount_sat) or btc_size_problem(btc_amount_sat, btc_fee_rate)


def _hours(sec: float) -> str:
    return f'{sec / 3600:.1f} h'


def btc_refund_seconds(btc_locktime: int, btc_height: int) -> float:
    """Pessimistic wall-clock time until the BTC refund opens."""
    return max(0, btc_locktime - btc_height) * BTC_BLOCK_SEC * BTC_SLOW


def mars_refund_seconds(mars_locktime: int, mars_height: int) -> float:
    """Pessimistic wall-clock time until the MARS refund opens."""
    return max(0, mars_locktime - mars_height) * MARS_BLOCK_SEC * MARS_FAST


def _is_height(value) -> bool:
    return (isinstance(value, int) and not isinstance(value, bool)
            and 0 < value < LOCKTIME_THRESHOLD)


def locktime_problem(locktime, height: int, max_blocks: int, chain: str) -> Optional[str]:
    """Return a reason unless ``locktime`` is a block height above the tip
    ``height`` and at most ``max_blocks`` beyond it."""
    if not _is_height(locktime):
        return f'the {chain} refund time is not a block height ({locktime!r})'
    if locktime <= height:
        return f'the {chain} refund is already open'
    if locktime > height + max_blocks:
        return (f'the {chain} refund is {locktime - height} blocks away '
                f'(at most {max_blocks} expected)')
    return None


def refund_order_problem(mars_locktime: int, mars_height: int,
                         btc_locktime: int, btc_height: int) -> Optional[str]:
    """Return a reason if the refund clocks are unsafe, else None."""
    if not (mars_locktime and btc_locktime and _is_height(mars_height)
            and _is_height(btc_height)):
        return 'missing block heights; cannot check the refund times'
    problem = (locktime_problem(mars_locktime, mars_height, MAX_MARS_LOCK_BLOCKS, 'MARS')
               or locktime_problem(btc_locktime, btc_height, MAX_BTC_LOCK_BLOCKS, 'Bitcoin'))
    if problem:
        return problem
    gap = mars_refund_seconds(mars_locktime, mars_height) - btc_refund_seconds(btc_locktime, btc_height)
    if gap < MIN_REFUND_GAP_SEC:
        return ('the seller could reclaim the MARS too soon after the Bitcoin refund opens '
                f'(margin {_hours(max(gap, 0))}, need {_hours(MIN_REFUND_GAP_SEC)})')
    return None


def btc_window_problem(btc_locktime: int, btc_height: int) -> Optional[str]:
    """Return a reason if there is too little time left to pay and claim BTC
    (fewer than BUYER_PAY_MIN_BLOCKS Bitcoin blocks before the refund)."""
    if not (btc_locktime and _is_height(btc_height)):
        return 'missing Bitcoin block height'
    problem = locktime_problem(btc_locktime, btc_height, MAX_BTC_LOCK_BLOCKS, 'Bitcoin')
    if problem:
        return problem
    left = btc_locktime - btc_height
    if left < BUYER_PAY_MIN_BLOCKS:
        return (f'only {left} Bitcoin blocks (about {_hours(left * BTC_BLOCK_SEC)}) '
                f'left before the Bitcoin refund opens (need {BUYER_PAY_MIN_BLOCKS})')
    return None


def accept_problem(mars_amount_sat, btc_amount_sat, mars_locktime,
                   mars_height: int, btc_height: int, btc_fee_rate=None) -> Optional[str]:
    """Why a buyer should not accept this offer now, or None. The buyer's
    BTC refund would open BTC_TIMELOCK_BLOCKS after ``btc_height``."""
    btc_locktime = btc_height + BTC_TIMELOCK_BLOCKS if _is_height(btc_height) else 0
    return (offer_size_problem(mars_amount_sat, btc_amount_sat, btc_fee_rate)
            or refund_order_problem(mars_locktime, mars_height, btc_locktime, btc_height)
            or btc_window_problem(btc_locktime, btc_height))


def maker_claim_problem(btc_locktime: int, btc_height: int) -> Optional[str]:
    """Return a reason if it is too late for the maker to claim the BTC.

    Claiming reveals the secret. If the claim is still unconfirmed when the
    BTC refund opens, the taker could refund the BTC and use the revealed
    secret to take the MARS as well. Too close to the refund, the maker
    lets the swap unwind instead: the taker refunds BTC, the maker MARS.
    """
    if not (btc_locktime and btc_height):
        return 'missing Bitcoin block height'
    left = btc_locktime - btc_height
    if left < MAKER_CLAIM_MARGIN_BLOCKS:
        return (f'only {max(left, 0)} Bitcoin blocks before the BTC refund opens '
                f'(need {MAKER_CLAIM_MARGIN_BLOCKS})')
    return None


def expected_mars_htlc(payment_hash160: str, taker_pubkey: str, maker_pubkey: str,
                       mars_locktime: int) -> Tuple[bytes, str]:
    """The MARS lockbox a taker expects: the taker claims with the secret,
    the maker refunds after ``mars_locktime``. Built only from values the
    taker knows, never from anything the maker sent."""
    script = create_htlc_script(
        payment_hash160=bytes.fromhex(payment_hash160),
        recipient_pubkey=bytes.fromhex(taker_pubkey),
        sender_pubkey=bytes.fromhex(maker_pubkey),
        locktime=mars_locktime,
    )
    return script, htlc_to_p2wsh_address(script, Chain.MARS)


def confirmations(tx_height: int, tip_height: int) -> int:
    """Electrum convention: height <= 0 means unconfirmed."""
    if not tx_height or tx_height <= 0 or not tip_height:
        return 0
    return max(0, tip_height - tx_height + 1)


def pick_mars_funding(candidates: Iterable[dict], expected_address: str,
                      min_amount_sat: int, tip_height: int,
                      min_confirmations: int = MARS_MIN_CONFIRMATIONS
                      ) -> Tuple[Optional[dict], str]:
    """Choose the output that funds the expected MARS lockbox.

    ``candidates`` are dicts with ``txid``, ``vout``, ``address``, ``value``
    and ``height``. Returns ``(funding, status)``; ``funding`` is None until
    an output at the expected address holds enough MARS with enough
    confirmations, and ``status`` says what we are waiting for.
    """
    best_unconfirmed = None
    for c in candidates:
        if c.get('address') != expected_address or c.get('value', 0) < min_amount_sat:
            continue
        conf = confirmations(c.get('height', 0), tip_height)
        if conf >= min_confirmations:
            return dict(c, confirmations=conf), 'verified'
        if best_unconfirmed is None or conf > best_unconfirmed:
            best_unconfirmed = conf
    if best_unconfirmed is None:
        return None, 'Waiting for the seller to lock MARS…'
    return None, (f'Seller locked MARS; waiting for confirmations '
                  f'({best_unconfirmed}/{min_confirmations})…')
