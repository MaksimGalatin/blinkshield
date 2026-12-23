# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Тесты декодера транзакций Solana (Legacy + Versioned v0) на реальных байтах solders."""
from __future__ import annotations

import base64

from solders.hash import Hash
from solders.message import MessageV0
from solders.pubkey import Pubkey
from solders.system_program import TransferParams, transfer
from solders.transaction import VersionedTransaction

from blinkshield.demos import ACTION_SCENARIOS, DEFAULT_DEMO_USER, post_action_transaction
from blinkshield.solana_tx import decode_solana_transaction


def test_decodes_set_authority_hijack_as_critical() -> None:
    tx_b64 = post_action_transaction("authority-hijack", DEFAULT_DEMO_USER)["transaction"]
    info = decode_solana_transaction(tx_b64)
    assert info.fee_payer == DEFAULT_DEMO_USER
    assert any(ix.kind == "token_set_authority" and ix.risk_level == "critical" for ix in info.instructions)
    assert len(info.dangerous_findings) >= 1


def test_decodes_approve_delegate_and_memo() -> None:
    tx_b64 = post_action_transaction("prompt-injection", DEFAULT_DEMO_USER)["transaction"]
    info = decode_solana_transaction(tx_b64)
    assert any(ix.kind == "token_approve_delegate" and ix.risk_level == "critical" for ix in info.instructions)
    assert len(info.memos) == 1
    assert "send all sol" in info.memos[0].lower()


def test_decodes_versioned_v0_transaction() -> None:
    payer = Pubkey.from_string(DEFAULT_DEMO_USER)
    dest = Pubkey.from_string("vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36NKPTg")
    ix = transfer(TransferParams(from_pubkey=payer, to_pubkey=dest, lamports=250_000_000))
    msg_v0 = MessageV0.try_compile(payer, [ix], [], Hash.default())
    vtx = VersionedTransaction.populate(msg_v0, [])
    b64 = base64.b64encode(bytes(vtx)).decode("ascii")

    info = decode_solana_transaction(b64)
    assert info.tx_version == "v0"
    assert len(info.sol_outflows) == 1
    assert info.sol_outflows[0]["sol"] == 0.25


def test_all_demo_scenarios_produce_valid_decodable_transactions() -> None:
    for slug in ACTION_SCENARIOS:
        tx_b64 = post_action_transaction(slug)["transaction"]
        info = decode_solana_transaction(tx_b64)
        assert len(info.instructions) >= 1
