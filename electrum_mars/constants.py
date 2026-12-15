# -*- coding: utf-8 -*-
#
# Electrum - lightweight Bitcoin client
# Copyright (C) 2018 The Electrum developers
#
# Permission is hereby granted, free of charge, to any person
# obtaining a copy of this software and associated documentation files
# (the "Software"), to deal in the Software without restriction,
# including without limitation the rights to use, copy, modify, merge,
# publish, distribute, sublicense, and/or sell copies of the Software,
# and to permit persons to whom the Software is furnished to do so,
# subject to the following conditions:
#
# The above copyright notice and this permission notice shall be
# included in all copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
# EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
# MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
# NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS
# BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN
# ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
# CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.

import os
import json

from .util import inv_dict, all_subclasses
from . import bitcoin


def read_json(filename, default):
    path = os.path.join(os.path.dirname(__file__), filename)
    try:
        with open(path, 'r') as f:
            r = json.loads(f.read())
    except:
        r = default
    return r


GIT_REPO_URL = "https://github.com/marscoin/electrum-mars"
GIT_REPO_ISSUES_URL = "https://github.com/marscoin/electrum-mars/issues"
BIP39_WALLET_FORMATS = read_json('bip39_wallet_formats.json', [])


class AbstractNet:

    NET_NAME: str
    TESTNET: bool
    WIF_PREFIX: int
    ADDRTYPE_P2PKH: int
    ADDRTYPE_P2SH: int
    SEGWIT_HRP: str
    BOLT11_HRP: str
    GENESIS: str
    BLOCK_HEIGHT_FIRST_LIGHTNING_CHANNELS: int = 0
    BIP44_COIN_TYPE: int
    PQ_COIN_TYPE: int = 1
    PQ_ACTIVATION_HEIGHT: int = 0  # 0 = inactive until scheduled (buried height, D-02)
    RESCUE_ACTIVATION_HEIGHT: int = 0  # H_r: Emergency Rescue MRC v1 indexing height
    PQ_REORG_MARGIN: int = 0  # Extra confirmation buffer before wallet creates PQ outputs
    LN_REALM_BYTE: int

    @classmethod
    def is_pq_active(cls, height: int) -> bool:
        """Whether P2WPQH (witness v2) consensus rules are active at `height`."""
        return cls.PQ_ACTIVATION_HEIGHT > 0 and height >= cls.PQ_ACTIVATION_HEIGHT

    @classmethod
    def is_pq_wallet_safe(cls, tip_height: int) -> bool:
        """Whether P2WPQH outputs are safe for wallet creation/signing (includes reorg margin)."""
        if cls.PQ_ACTIVATION_HEIGHT <= 0:
            return False
        return (tip_height + 1) >= (cls.PQ_ACTIVATION_HEIGHT + cls.PQ_REORG_MARGIN)

    @classmethod
    def is_rescue_active(cls, height: int) -> bool:
        """Whether Emergency Rescue MRC v1 commitment indexing (H_r) is active at `height`."""
        return cls.RESCUE_ACTIVATION_HEIGHT > 0 and height >= cls.RESCUE_ACTIVATION_HEIGHT

    @classmethod
    def max_checkpoint(cls) -> int:
        return max(0, len(cls.CHECKPOINTS) * 2016 - 1)

    @classmethod
    def rev_genesis_bytes(cls) -> bytes:
        return bytes.fromhex(bitcoin.rev_hex(cls.GENESIS))


class BitcoinMainnet(AbstractNet):

    NET_NAME = "mainnet"
    TESTNET = False
    WIF_PREFIX = 0x80
    ADDRTYPE_P2PKH = 50
    ADDRTYPE_P2SH = 52
    SEGWIT_HRP = "mars"
    BOLT11_HRP = SEGWIT_HRP
    GENESIS = "06e005f86644f15d2e4c62b59a038c798a3b0816ba58dcc8c91e02ce5a685299"
    DEFAULT_PORTS = {'t': '50001', 's': '50002'}
    DEFAULT_SERVERS = read_json('servers.json', {})
    CHECKPOINTS = read_json('checkpoints.json', [])
    BLOCK_HEIGHT_FIRST_LIGHTNING_CHANNELS = 497000

    XPRV_HEADERS = {
        'standard':    0x0488ade4,  # xprv
        'p2wpkh-p2sh': 0x049d7878,  # yprv
        'p2wsh-p2sh':  0x0295b005,  # Yprv
        'p2wpkh':      0x04b2430c,  # zprv
        'p2wsh':       0x02aa7a99,  # Zprv
    }
    XPRV_HEADERS_INV = inv_dict(XPRV_HEADERS)
    XPUB_HEADERS = {
        'standard':    0x0488b21e,  # xpub
        'p2wpkh-p2sh': 0x049d7cb2,  # ypub
        'p2wsh-p2sh':  0x0295b43f,  # Ypub
        'p2wpkh':      0x04b24746,  # zpub
        'p2wsh':       0x02aa7ed3,  # Zpub
    }
    XPUB_HEADERS_INV = inv_dict(XPUB_HEADERS)
    BIP44_COIN_TYPE = 2
    PQ_COIN_TYPE = 107
    PQ_ACTIVATION_HEIGHT = 3_642_000  # Locked Stage 1 buried activation height (v29.0.0, ~2027-01-11 UTC)
    RESCUE_ACTIVATION_HEIGHT = 3_642_000  # H_r bundled with H_pq in Stage 1
    PQ_REORG_MARGIN = 6  # Require 6 blocks past H_pq before wallet emits mars1z... outputs
    LN_REALM_BYTE = 0
    LN_DNS_SEEDS = [
        'mars.nodes.lightning.directory.',
    ]


class BitcoinTestnet(AbstractNet):

    NET_NAME = "testnet"
    TESTNET = True
    WIF_PREFIX = 0xbf
    ADDRTYPE_P2PKH = 111
    ADDRTYPE_P2SH = 58
    SEGWIT_HRP = "tmars"
    BOLT11_HRP = SEGWIT_HRP
    PQ_ACTIVATION_HEIGHT = 1
    RESCUE_ACTIVATION_HEIGHT = 1
    GENESIS = "395427a340a27e01cf481c7001f6c1d1fdb3b3a1a0dfdb27ff14066444627e42"
    DEFAULT_PORTS = {'t': '51001', 's': '51002'}
    DEFAULT_SERVERS = read_json('servers_testnet.json', {})
    CHECKPOINTS = read_json('checkpoints_testnet.json', [])

    XPRV_HEADERS = {
        'standard':    0x04358394,  # tprv
        'p2wpkh-p2sh': 0x044a4e28,  # uprv
        'p2wsh-p2sh':  0x024285b5,  # Uprv
        'p2wpkh':      0x045f18bc,  # vprv
        'p2wsh':       0x02575048,  # Vprv
    }
    XPRV_HEADERS_INV = inv_dict(XPRV_HEADERS)
    XPUB_HEADERS = {
        'standard':    0x043587cf,  # tpub
        'p2wpkh-p2sh': 0x044a5262,  # upub
        'p2wsh-p2sh':  0x024289ef,  # Upub
        'p2wpkh':      0x045f1cf6,  # vpub
        'p2wsh':       0x02575483,  # Vpub
    }
    XPUB_HEADERS_INV = inv_dict(XPUB_HEADERS)
    BIP44_COIN_TYPE = 1
    LN_REALM_BYTE = 1
    LN_DNS_SEEDS = [  # TODO investigate this again
        #'test.nodes.lightning.directory.',  # times out.
        #'lseed.bitcoinstats.com.',  # ignores REALM byte and returns mainnet peers...
    ]


class BitcoinRegtest(BitcoinTestnet):

    NET_NAME = "regtest"
    SEGWIT_HRP = "rmars"
    BOLT11_HRP = SEGWIT_HRP
    PQ_COIN_TYPE = 1
    PQ_ACTIVATION_HEIGHT = 1
    RESCUE_ACTIVATION_HEIGHT = 1
    GENESIS = "530827f38f93b43ed12af0b3ad25a288dc02ed74d6d7857862df51fc56c416f9"
    DEFAULT_SERVERS = read_json('servers_regtest.json', {})
    CHECKPOINTS = []
    LN_DNS_SEEDS = []


class BitcoinMarsqnet(BitcoinTestnet):

    NET_NAME = "marsqnet"
    WIF_PREFIX = 0xef
    ADDRTYPE_P2PKH = 111
    ADDRTYPE_P2SH = 196
    SEGWIT_HRP = "mqt"
    BOLT11_HRP = SEGWIT_HRP
    PQ_COIN_TYPE = 1
    PQ_ACTIVATION_HEIGHT = 1
    RESCUE_ACTIVATION_HEIGHT = 1
    GENESIS = "61174bcc4b3b9face187ef053b97aad26a07ab227a6647cc6ef38f21d0249a08"
    DEFAULT_SERVERS = {}
    CHECKPOINTS = []
    LN_DNS_SEEDS = []


class BitcoinSimnet(BitcoinTestnet):

    NET_NAME = "simnet"
    WIF_PREFIX = 0x64
    ADDRTYPE_P2PKH = 0x3f
    ADDRTYPE_P2SH = 0x7b
    SEGWIT_HRP = "sb"
    BOLT11_HRP = SEGWIT_HRP
    GENESIS = "683e86bd5c6d110d91b94b97137ba6bfe02dbbdb8e3dff722a669b5d69d77af6"
    DEFAULT_SERVERS = read_json('servers_regtest.json', {})
    CHECKPOINTS = []
    LN_DNS_SEEDS = []


class BitcoinSignet(BitcoinTestnet):

    NET_NAME = "signet"
    BOLT11_HRP = "tbs"
    GENESIS = "00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6"
    DEFAULT_SERVERS = read_json('servers_signet.json', {})
    CHECKPOINTS = []
    LN_DNS_SEEDS = []


NETS_LIST = tuple(all_subclasses(AbstractNet))

# don't import net directly, import the module instead (so that net is singleton)
net = BitcoinMainnet

def set_signet():
    global net
    net = BitcoinSignet

def set_simnet():
    global net
    net = BitcoinSimnet

def set_mainnet():
    global net
    net = BitcoinMainnet

def set_testnet():
    global net
    net = BitcoinTestnet

def set_regtest():
    global net
    net = BitcoinRegtest

def set_marsqnet():
    global net
    net = BitcoinMarsqnet
