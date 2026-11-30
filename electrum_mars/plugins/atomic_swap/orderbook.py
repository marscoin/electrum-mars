"""
P2P order book for atomic swap offers.

Offers are relayed via ElectrumX servers (message relay only, no custody).
For MVP, offers can also be exchanged manually or via a simple JSON API.

Each offer contains:
- mars_amount: how much MARS is being sold
- btc_amount: how much BTC is wanted in return
- maker_pubkey: the maker's ephemeral pubkey for this offer
- payment_hash160: the hash for the HTLC
- mars_htlc_address: where the MARS will be locked
- expires_at: when the offer expires
- signature: signed by maker's wallet key for authenticity
"""

import time
import json
import math
import re
from typing import List, Optional, Dict
from dataclasses import dataclass, asdict

from electrum_mars.logging import get_logger

from .safety import DUST_SAT, MARS_SPEND_FEE_SAT

_logger = get_logger(__name__)

_OFFER_ID = re.compile(r'^[0-9a-f]{8,64}$')
_PUBKEY = re.compile(r'^0[23][0-9a-f]{64}$')
_HASH160 = re.compile(r'^[0-9a-f]{40}$')
LOCKTIME_THRESHOLD = 500_000_000   # at or above: a Unix time, not a block height


def _is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_number(value) -> bool:
    return (isinstance(value, (int, float)) and not isinstance(value, bool)
            and math.isfinite(value))


@dataclass
class SwapOffer:
    """An atomic swap offer published to the order book."""
    offer_id: str
    mars_amount_sat: int          # MARS being sold (in satoshis)
    btc_amount_sat: int           # BTC wanted (in satoshis)
    rate: float                   # BTC per MARS
    maker_pubkey: str             # hex, ephemeral pubkey
    payment_hash160: str          # hex, 20 bytes
    mars_htlc_address: str        # P2WSH address where MARS will be locked
    mars_htlc_script: str         # hex, the witness script
    mars_locktime: int            # block height for CLTV
    expires_at: float             # unix timestamp
    maker_address: str = ""       # maker's Marscoin address (for identification)
    last_seen: float = 0.0        # unix timestamp of last heartbeat/refresh
    signature: str = ""           # signature of offer data

    def is_expired(self) -> bool:
        return time.time() > self.expires_at

    def to_json(self) -> str:
        return json.dumps(asdict(self))

    @classmethod
    def from_json(cls, data: str) -> 'SwapOffer':
        offer = cls.from_dict(json.loads(data))
        if offer is None:
            raise ValueError('malformed swap offer')
        return offer

    @classmethod
    def from_dict(cls, d) -> Optional['SwapOffer']:
        """An offer from a relay or an import, or None if it is malformed.

        Offers are unsigned bulletin-board entries, so every field a buyer
        builds the swap from is checked. Unknown fields are ignored (newer
        relays add some), and the rate is worked out from the amounts, never
        taken from the offer."""
        if not isinstance(d, dict):
            return None
        offer_id, pubkey, hash160 = d.get('offer_id'), d.get('maker_pubkey'), d.get('payment_hash160')
        mars, btc, locktime = d.get('mars_amount_sat'), d.get('btc_amount_sat'), d.get('mars_locktime')
        expires_at = d.get('expires_at')
        if not (isinstance(offer_id, str) and _OFFER_ID.match(offer_id)):
            return None
        if not (isinstance(pubkey, str) and _PUBKEY.match(pubkey)):
            return None
        if not (isinstance(hash160, str) and _HASH160.match(hash160)):
            return None
        # Amounts that would leave nothing to claim after the fees. The
        # BTC side depends on the fee rate and is checked on acceptance.
        if not (_is_int(mars) and mars > MARS_SPEND_FEE_SAT + DUST_SAT
                and _is_int(btc) and btc > DUST_SAT):
            return None
        if not (_is_int(locktime) and 0 < locktime < LOCKTIME_THRESHOLD):
            return None
        if not _is_number(expires_at):
            return None
        text = {}
        for name in ('mars_htlc_address', 'mars_htlc_script', 'maker_address'):
            value = d.get(name, '')
            if not isinstance(value, str):
                return None
            text[name] = value
        last_seen = d.get('last_seen', 0.0)
        signature = d.get('signature', '')
        return cls(
            offer_id=offer_id, mars_amount_sat=mars, btc_amount_sat=btc, rate=btc / mars,
            maker_pubkey=pubkey, payment_hash160=hash160, mars_locktime=locktime,
            expires_at=float(expires_at),
            last_seen=float(last_seen) if _is_number(last_seen) else 0.0,
            signature=signature if isinstance(signature, str) else '',
            **text)

    @property
    def mars_amount(self) -> float:
        return self.mars_amount_sat / 1e8

    @property
    def btc_amount(self) -> float:
        return self.btc_amount_sat / 1e8


class OrderBook:
    """Manages swap offers — the P2P order book.

    In the MVP, offers are stored locally and can be:
    1. Published/fetched via ElectrumX RPC (when server support is added)
    2. Exchanged manually via JSON copy/paste
    3. Shared via a simple REST endpoint

    The order book is non-custodial — it only stores messages.
    """

    def __init__(self):
        self._offers: Dict[str, SwapOffer] = {}
        self._my_offers: Dict[str, SwapOffer] = {}

    def add_offer(self, offer: SwapOffer):
        """Add an offer to the local order book."""
        if not offer.is_expired():
            self._offers[offer.offer_id] = offer
            _logger.info(f"Added offer {offer.offer_id[:8]}: "
                        f"{offer.mars_amount:.2f} MARS for {offer.btc_amount:.6f} BTC")

    def add_my_offer(self, offer: SwapOffer):
        """Track an offer I created."""
        self._my_offers[offer.offer_id] = offer
        self.add_offer(offer)

    def remove_offer(self, offer_id: str):
        """Remove an offer from the order book."""
        self._offers.pop(offer_id, None)
        self._my_offers.pop(offer_id, None)

    def get_offers(self, min_mars: int = 0, max_rate: float = float('inf')
                   ) -> List[SwapOffer]:
        """Get available offers, sorted by best rate.

        Args:
            min_mars: minimum MARS amount in satoshis
            max_rate: maximum BTC/MARS rate

        Returns:
            List of offers sorted by rate (best first)
        """
        self._cleanup_expired()
        offers = [
            o for o in self._offers.values()
            if not o.is_expired()
            and o.mars_amount_sat >= min_mars
            and o.rate <= max_rate
            and o.offer_id not in self._my_offers  # don't show own offers
        ]
        return sorted(offers, key=lambda o: o.rate)

    def get_my_offers(self) -> List[SwapOffer]:
        """Get offers I've created."""
        self._cleanup_expired()
        return [o for o in self._my_offers.values() if not o.is_expired()]

    def get_best_offer(self, mars_amount_sat: int = 0) -> Optional[SwapOffer]:
        """Get the best available offer (lowest rate)."""
        offers = self.get_offers(min_mars=mars_amount_sat)
        return offers[0] if offers else None

    def _cleanup_expired(self):
        """Remove expired offers."""
        expired = [oid for oid, o in self._offers.items() if o.is_expired()]
        for oid in expired:
            self._offers.pop(oid, None)
            self._my_offers.pop(oid, None)

    def export_offers_json(self) -> str:
        """Export all offers as JSON (for manual sharing)."""
        self._cleanup_expired()
        return json.dumps([asdict(o) for o in self._offers.values()], indent=2)

    def import_offers_json(self, data: str) -> int:
        """Import offers from JSON (for manual sharing). Malformed offers
        are skipped; returns how many were imported."""
        offers = json.loads(data)
        if isinstance(offers, dict):
            offers = [offers]
        if not isinstance(offers, list):
            raise ValueError('expected a list of offers')
        imported = 0
        for o in offers:
            offer = SwapOffer.from_dict(o)
            if offer is None:
                _logger.info('Skipped a malformed offer in the import')
                continue
            self.add_offer(offer)
            imported += 1
        return imported

    async def fetch_from_electrumx(self, network) -> List[SwapOffer]:
        """Fetch offers from ALL connected ElectrumX servers.

        Queries every interface in parallel via atomicswap.get_offers
        and merges the results. This catches offers that only exist on
        servers other than the primary, which is useful when server-
        side gossip is not yet fully propagated (or not all servers
        support the extension).

        Also PRUNES offers that no server reports anymore (except our
        own offers which we keep locally).
        """
        import asyncio as _asyncio
        try:
            with network.interfaces_lock:
                interfaces = list(network.interfaces.values())
            if not interfaces:
                return []

            async def query_one(iface):
                try:
                    result = await iface.session.send_request(
                        'atomicswap.get_offers', [], timeout=15)
                    if isinstance(result, list):
                        return result
                except Exception:
                    # Server doesn't support atomic swap, or timed out
                    pass
                return []

            # Query all servers in parallel
            results = await _asyncio.gather(
                *[query_one(iface) for iface in interfaces],
                return_exceptions=True)

            # Flatten, dedupe by offer_id, count how many servers had each
            merged = {}  # offer_id -> offer dict
            any_server_responded = False
            for result in results:
                if isinstance(result, Exception):
                    continue
                if result is None:
                    continue
                any_server_responded = True
                for item in result:
                    oid = item.get('offer_id') if isinstance(item, dict) else None
                    if isinstance(oid, str) and oid and oid not in merged:
                        merged[oid] = item

            if not any_server_responded:
                _logger.debug('atomicswap: no servers responded')
                return []

            # Prune local offers no server reports (except our own)
            server_ids = set(merged.keys())
            to_remove = [
                oid for oid in list(self._offers.keys())
                if oid not in server_ids and oid not in self._my_offers
            ]
            for oid in to_remove:
                del self._offers[oid]

            if merged:
                num_servers = sum(1 for r in results
                                  if isinstance(r, list))
                # One malformed offer must not empty the book: check and
                # skip offers one by one.
                offers = []
                skipped = 0
                for item in merged.values():
                    offer = SwapOffer.from_dict(item)
                    if offer is None:
                        skipped += 1
                        continue
                    self.add_offer(offer)
                    offers.append(offer)
                _logger.info(
                    f"Fetched {len(offers)} offers from "
                    f"{num_servers} ElectrumX server(s)"
                    + (f", skipped {skipped} malformed" if skipped else ""))
                return offers
            return []
        except Exception as e:
            # Server doesn't support atomic swap RPC — that's OK
            _logger.debug(f"ElectrumX atomicswap not available: {e}")
        return []

    async def publish_to_electrumx(self, network, offer: SwapOffer) -> bool:
        """Publish an offer to ALL connected ElectrumX servers.

        Sending to every known server in parallel maximizes propagation
        speed in case server-side gossip isn't fully deployed or fails
        to reach some peers. Returns True if at least one server accepted.
        """
        import asyncio as _asyncio
        try:
            with network.interfaces_lock:
                interfaces = list(network.interfaces.values())
            if not interfaces:
                return False

            offer_dict = asdict(offer)

            async def publish_one(iface):
                try:
                    await iface.session.send_request(
                        'atomicswap.post_offer', [offer_dict], timeout=15)
                    return True
                except Exception:
                    return False

            results = await _asyncio.gather(
                *[publish_one(iface) for iface in interfaces],
                return_exceptions=True)
            success_count = sum(1 for r in results if r is True)
            if success_count > 0:
                _logger.info(
                    f"Published offer {offer.offer_id[:8]} to "
                    f"{success_count}/{len(interfaces)} ElectrumX server(s)")
                return True
            return False
        except Exception as e:
            _logger.debug(f"Could not publish to ElectrumX: {e}")
            return False
