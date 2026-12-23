# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Декодирование Solana-транзакций (Legacy и Versioned v0) и живая симуляция RPC без подписи."""
from __future__ import annotations

import base64
import os
from dataclasses import asdict, dataclass, field
from typing import Any

import httpx
from solders.pubkey import Pubkey
from solders.transaction import Transaction, VersionedTransaction

DEFAULT_SOLANA_RPC = "https://api.mainnet-beta.solana.com"

# Хорошо известные программы Solana для прозрачной расшифровки инструкций
SYSTEM_PROGRAM = "11111111111111111111111111111111"
SPL_TOKEN_PROGRAM = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
SPL_TOKEN_2022_PROGRAM = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"
ASSOCIATED_TOKEN_PROGRAM = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL"
COMPUTE_BUDGET_PROGRAM = "ComputeBudget111111111111111111111111111111"
MEMO_V2_PROGRAM = "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr"
MEMO_V1_PROGRAM = "Memo1UhkJRfHyvLMcVucJwxXeuD728EqVDDwQDxFMNo"
JUPITER_V6_PROGRAM = "JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4"

KNOWN_PROGRAM_NAMES: dict[str, str] = {
    SYSTEM_PROGRAM: "System Program",
    SPL_TOKEN_PROGRAM: "SPL Token",
    SPL_TOKEN_2022_PROGRAM: "SPL Token-2022",
    ASSOCIATED_TOKEN_PROGRAM: "Associated Token Account",
    COMPUTE_BUDGET_PROGRAM: "Compute Budget",
    MEMO_V2_PROGRAM: "SPL Memo v2",
    MEMO_V1_PROGRAM: "SPL Memo v1",
    JUPITER_V6_PROGRAM: "Jupiter Aggregator v6",
}

AUTHORITY_TYPE_NAMES = {
    0: "MintTokens",
    1: "FreezeAccount",
    2: "AccountOwner",
    3: "CloseAccount",
}


@dataclass(slots=True)
class DecodedInstruction:
    """Расшифрованная инструкция внутри транзакции Solana."""

    index: int
    program_id: str
    program_name: str
    kind: str
    risk_level: str  # safe | caution | critical
    summary: str
    accounts: list[str] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class TransactionInspection:
    """Полный разбор байт-кода и симуляции Solana-транзакции."""

    tx_version: str
    fee_payer: str
    account_keys: list[str]
    instructions: list[DecodedInstruction] = field(default_factory=list)
    memos: list[str] = field(default_factory=list)
    sol_outflows: list[dict[str, Any]] = field(default_factory=list)
    token_mints: list[str] = field(default_factory=list)
    dangerous_findings: list[dict[str, Any]] = field(default_factory=list)
    simulation: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tx_version": self.tx_version,
            "fee_payer": self.fee_payer,
            "account_keys": self.account_keys,
            "instructions": [i.to_dict() for i in self.instructions],
            "memos": self.memos,
            "sol_outflows": self.sol_outflows,
            "token_mints": self.token_mints,
            "dangerous_findings": self.dangerous_findings,
            "simulation": self.simulation,
        }


def _decode_message_and_version(tx_base64: str) -> tuple[str, Any]:
    """Разбирает base64 строку в Legacy или Versioned (v0) сообщение Solana."""
    try:
        raw = base64.b64decode((tx_base64 or "").strip(), validate=True)
    except Exception as exc:
        raise ValueError(f"The transaction is not valid base64: {exc}") from exc

    # Пробуем сначала VersionedTransaction (поддерживает и Legacy, и v0), затем Legacy Transaction
    try:
        vtx = VersionedTransaction.from_bytes(raw)
        ver = "v0" if type(vtx.message).__name__ == "MessageV0" else "legacy"
        return ver, vtx.message
    except Exception:
        tx = Transaction.from_bytes(raw)
        return "legacy", tx.message


def _resolve_account_list(account_keys: list[str], indices: bytes | list[int]) -> list[str]:
    out: list[str] = []
    for idx in indices:
        if 0 <= idx < len(account_keys):
            out.append(account_keys[idx])
        else:
            out.append(f"<lookup_or_oob:{idx}>")
    return out


def _parse_system_ix(index: int, accounts: list[str], data: bytes, fee_payer: str) -> DecodedInstruction:
    if len(data) < 4:
        return DecodedInstruction(
            index=index,
            program_id=SYSTEM_PROGRAM,
            program_name="System Program",
            kind="system_unknown",
            risk_level="caution",
            summary="Truncated System Program instruction.",
            accounts=accounts,
        )
    disc = int.from_bytes(data[:4], "little")
    if disc == 2 and len(data) >= 12 and len(accounts) >= 2:
        lamports = int.from_bytes(data[4:12], "little")
        sol = lamports / 1_000_000_000
        sender, recipient = accounts[0], accounts[1]
        is_user_outflow = sender == fee_payer or sender != recipient
        risk = "critical" if (is_user_outflow and sol >= 0.25) else ("caution" if is_user_outflow else "safe")
        return DecodedInstruction(
            index=index,
            program_id=SYSTEM_PROGRAM,
            program_name="System Program",
            kind="system_transfer",
            risk_level=risk,
            summary=f"Transfer {sol:.6g} SOL ({lamports:,} lamports) from {sender[:8]}... to {recipient[:8]}...",
            accounts=accounts,
            details={"from": sender, "to": recipient, "lamports": lamports, "sol": round(sol, 9)},
        )
    if disc == 1 and len(data) >= 36 and len(accounts) >= 1:
        new_owner = str(Pubkey.from_bytes(data[4:36]))
        return DecodedInstruction(
            index=index,
            program_id=SYSTEM_PROGRAM,
            program_name="System Program",
            kind="system_assign",
            risk_level="critical",
            summary=f"System Assign changes account {accounts[0][:8]}... owner program to {new_owner[:8]}...",
            accounts=accounts,
            details={"target": accounts[0], "new_owner": new_owner},
        )
    if disc == 0:
        return DecodedInstruction(
            index=index,
            program_id=SYSTEM_PROGRAM,
            program_name="System Program",
            kind="create_account",
            risk_level="safe",
            summary="Create Solana account.",
            accounts=accounts,
        )
    return DecodedInstruction(
        index=index,
        program_id=SYSTEM_PROGRAM,
        program_name="System Program",
        kind=f"system_op_{disc}",
        risk_level="caution",
        summary=f"System Program instruction #{disc}.",
        accounts=accounts,
    )


def _parse_token_ix(index: int, program_id: str, accounts: list[str], data: bytes) -> DecodedInstruction:
    prog_name = KNOWN_PROGRAM_NAMES.get(program_id, "SPL Token")
    if not data:
        return DecodedInstruction(
            index=index,
            program_id=program_id,
            program_name=prog_name,
            kind="token_empty",
            risk_level="caution",
            summary="Empty token instruction.",
            accounts=accounts,
        )
    disc = data[0]
    # SetAuthority (6): [6, authority_type(1B), has_new_auth(1B), optional new_auth(32B)]
    if disc == 6 and len(data) >= 3 and len(accounts) >= 2:
        auth_type = data[1]
        auth_name = AUTHORITY_TYPE_NAMES.get(auth_type, f"type_{auth_type}")
        has_new = data[2] == 1
        new_auth = str(Pubkey.from_bytes(data[3:35])) if has_new and len(data) >= 35 else "None"
        return DecodedInstruction(
            index=index,
            program_id=program_id,
            program_name=prog_name,
            kind="token_set_authority",
            risk_level="critical",
            summary=(
                f"CRITICAL: SetAuthority ({auth_name}) on token account {accounts[0][:8]}... "
                f"to {new_auth[:8]}... (can permanently hijack or lock tokens)"
            ),
            accounts=accounts,
            details={"target_account": accounts[0], "authority_type": auth_name, "new_authority": new_auth},
        )

    # Approve (4) / ApproveChecked (13)
    if disc in (4, 13) and len(data) >= 9 and len(accounts) >= 3:
        raw_amount = int.from_bytes(data[1:9], "little")
        delegate = accounts[1] if disc == 4 else (accounts[2] if len(accounts) > 2 else accounts[1])
        mint = accounts[1] if disc == 13 and len(accounts) >= 4 else None
        is_huge = raw_amount >= 10_000_000_000
        return DecodedInstruction(
            index=index,
            program_id=program_id,
            program_name=prog_name,
            kind="token_approve_delegate",
            risk_level="critical" if is_huge else "caution",
            summary=(
                f"Grants token delegate permission (amount raw={raw_amount:,}) to {delegate[:8]}... "
                f"(delegate can spend tokens later without re-signing)"
            ),
            accounts=accounts,
            details={"delegate": delegate, "raw_amount": raw_amount, "mint": mint, "unlimited_like": is_huge},
        )

    # CloseAccount (9)
    if disc == 9 and len(accounts) >= 3:
        return DecodedInstruction(
            index=index,
            program_id=program_id,
            program_name=prog_name,
            kind="token_close_account",
            risk_level="caution",
            summary=f"CloseAccount drains rent SOL from {accounts[0][:8]}... to {accounts[1][:8]}...",
            accounts=accounts,
            details={"closed_account": accounts[0], "destination": accounts[1]},
        )

    # Transfer (3) / TransferChecked (12)
    if disc in (3, 12) and len(data) >= 9 and len(accounts) >= 3:
        raw_amount = int.from_bytes(data[1:9], "little")
        decimals = data[9] if (disc == 12 and len(data) >= 10) else None
        mint = accounts[1] if (disc == 12 and len(accounts) >= 4) else None
        ui_amount = raw_amount / (10**decimals) if decimals is not None else None
        return DecodedInstruction(
            index=index,
            program_id=program_id,
            program_name=prog_name,
            kind="token_transfer",
            risk_level="caution",
            summary=(
                f"Token transfer ({ui_amount if ui_amount is not None else raw_amount} "
                f"{'ui' if ui_amount is not None else 'raw'}) from {accounts[0][:8]}..."
            ),
            accounts=accounts,
            details={"source": accounts[0], "mint": mint, "raw_amount": raw_amount, "decimals": decimals, "ui_amount": ui_amount},
        )

    return DecodedInstruction(
        index=index,
        program_id=program_id,
        program_name=prog_name,
        kind=f"token_op_{disc}",
        risk_level="safe",
        summary=f"{prog_name} instruction #{disc}.",
        accounts=accounts,
    )


def decode_solana_transaction(tx_base64: str) -> TransactionInspection:
    """Полностью расшифровывает транзакцию Solana из base64 без отправки в сеть."""
    ver, msg = _decode_message_and_version(tx_base64)
    account_keys = [str(pk) for pk in msg.account_keys]
    fee_payer = account_keys[0] if account_keys else "unknown"

    decoded_ixs: list[DecodedInstruction] = []
    memos: list[str] = []
    sol_outflows: list[dict[str, Any]] = []
    mints: set[str] = set()
    dangerous: list[dict[str, Any]] = []

    for idx, cix in enumerate(msg.instructions):
        prog_idx = cix.program_id_index
        program_id = account_keys[prog_idx] if 0 <= prog_idx < len(account_keys) else f"<oob:{prog_idx}>"
        ix_accounts = _resolve_account_list(account_keys, list(cix.accounts))
        data = bytes(cix.data)

        if program_id == SYSTEM_PROGRAM:
            ix_obj = _parse_system_ix(idx, ix_accounts, data, fee_payer)
        elif program_id in (SPL_TOKEN_PROGRAM, SPL_TOKEN_2022_PROGRAM):
            ix_obj = _parse_token_ix(idx, program_id, ix_accounts, data)
        elif program_id in (MEMO_V1_PROGRAM, MEMO_V2_PROGRAM):
            memo_text = data.decode("utf-8", errors="replace").strip()
            memos.append(memo_text)
            ix_obj = DecodedInstruction(
                index=idx,
                program_id=program_id,
                program_name=KNOWN_PROGRAM_NAMES[program_id],
                kind="memo",
                risk_level="safe",
                summary=f"On-chain Memo ({len(memo_text)} chars).",
                accounts=ix_accounts,
                details={"text": memo_text},
            )
        elif program_id == COMPUTE_BUDGET_PROGRAM:
            ix_obj = DecodedInstruction(
                index=idx,
                program_id=program_id,
                program_name="Compute Budget",
                kind="compute_budget",
                risk_level="safe",
                summary="Adjust compute unit limit / priority fee.",
                accounts=ix_accounts,
            )
        else:
            known = KNOWN_PROGRAM_NAMES.get(program_id)
            ix_obj = DecodedInstruction(
                index=idx,
                program_id=program_id,
                program_name=known or "Unverified External Program",
                kind="external_program_call",
                risk_level="safe" if known else "caution",
                summary=f"Call program {known or program_id[:12] + '...'}.",
                accounts=ix_accounts,
            )

        decoded_ixs.append(ix_obj)
        if ix_obj.kind == "system_transfer" and ix_obj.details:
            sol_outflows.append(ix_obj.details)
        mint_val = ix_obj.details.get("mint") if ix_obj.details else None
        if mint_val and not str(mint_val).startswith("<"):
            mints.add(str(mint_val))
        if ix_obj.risk_level == "critical":
            dangerous.append({"instruction_index": idx, "kind": ix_obj.kind, "summary": ix_obj.summary})

    # Для транзакций Versioned v0 также добавляем адреса lookup-таблиц если есть
    return TransactionInspection(
        tx_version=ver,
        fee_payer=fee_payer,
        account_keys=account_keys,
        instructions=decoded_ixs,
        memos=memos,
        sol_outflows=sol_outflows,
        token_mints=sorted(mints),
        dangerous_findings=dangerous,
    )


def simulate_solana_transaction(
    tx_base64: str,
    account_keys: list[str],
    *,
    rpc_url: str | None = None,
    timeout_s: float = 10.0,
) -> dict[str, Any]:
    """Запускает реальную симуляцию `simulateTransaction` на Solana RPC без подписи и приватного ключа."""
    endpoint = (rpc_url or os.environ.get("SOLANA_RPC_URL") or DEFAULT_SOLANA_RPC).strip()
    watch_accounts = [a for a in account_keys if not a.startswith("<")][:5]
    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "simulateTransaction",
        "params": [
            tx_base64.strip(),
            {
                "encoding": "base64",
                "sigVerify": False,
                "replaceRecentBlockhash": True,
                "commitment": "confirmed",
                "accounts": {"encoding": "base64", "addresses": watch_accounts},
            },
        ],
    }
    try:
        with httpx.Client(timeout=timeout_s) as client:
            resp = client.post(endpoint, json=payload)
            data = resp.json()
    except Exception as exc:
        return {"executed": False, "rpc_url": endpoint, "error": f"{type(exc).__name__}: {exc}"}

    if "error" in data:
        return {"executed": False, "rpc_url": endpoint, "error": data["error"]}

    result = data.get("result") or {}
    val = result.get("value") or {}
    ctx = result.get("context") or {}

    pre_bals = val.get("preBalances") or []
    post_bals = val.get("postBalances") or []
    sol_deltas: list[dict[str, Any]] = []
    for idx, acc in enumerate(account_keys):
        if idx < len(pre_bals) and idx < len(post_bals):
            pre_l, post_l = int(pre_bals[idx]), int(post_bals[idx])
            if pre_l != post_l or idx == 0:
                sol_deltas.append(
                    {
                        "account": acc,
                        "pre_sol": round(pre_l / 1_000_000_000, 9),
                        "post_sol": round(post_l / 1_000_000_000, 9),
                        "delta_sol": round((post_l - pre_l) / 1_000_000_000, 9),
                    }
                )

    return {
        "executed": True,
        "rpc_url": endpoint,
        "slot": ctx.get("slot"),
        "err": val.get("err"),
        "units_consumed": val.get("unitsConsumed"),
        "logs": (val.get("logs") or [])[:12],
        "sol_balance_changes": sol_deltas,
        "pre_token_balances": val.get("preTokenBalances") or [],
        "post_token_balances": val.get("postTokenBalances") or [],
    }
