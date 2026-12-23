# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Воспроизводимый скан реальных публичных Solana Blinks / Actions через BlinkShield."""
from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from blinkshield.inspector import inspect_blink_url

EXTERNAL_URLS = [
    # Живые активные веб-Blinks (разрешаются через <origin>/actions.json) и прямые Action API
    "https://tiplink.io/blinks/donate?dest=4Nd1mBQtrMJVYVfKf2PJy9NZUZdTAsp7D4xWLs4gDB4T",
    "https://tiplink.io/api/blinks/donate?dest=4Nd1mBQtrMJVYVfKf2PJy9NZUZdTAsp7D4xWLs4gDB4T",
    "https://solana-actions.vercel.app/transfer-sol",
    "https://solana-actions.vercel.app/memo",
    "https://solana-actions.vercel.app/api/actions/transfer-sol",
    "https://solana-actions.vercel.app/api/actions/memo",
    "https://solana-actions.vercel.app/api/actions/chaining-basics",
    "https://solana-actions.vercel.app/api/actions/stake",
    # Внешние пары Jupiter Blinks (на 14.12.2026 провайдер отдаёт HTTP 200 с disabled=true)
    "https://worker.jup.ag/blinks/swap/SOL-USDC",
    "https://worker.jup.ag/blinks/swap/USDC-SOL",
    "https://worker.jup.ag/blinks/swap/BONK-SOL",
    "https://worker.jup.ag/blinks/swap/JUP-USDC",
    "https://worker.jup.ag/blinks/swap/WIF-SOL",
    "https://worker.jup.ag/blinks/swap/RAY-USDC",
    "https://worker.jup.ag/blinks/swap/JTO-SOL",
    "https://worker.jup.ag/blinks/swap/PYTH-USDC",
    "https://worker.jup.ag/blinks/swap/RNDR-USDC",
    "https://worker.jup.ag/blinks/swap/POPCAT-SOL",
    "https://worker.jup.ag/blinks/swap/ORCA-USDC",
    "https://worker.jup.ag/blinks/swap/USDT-SOL",
]


def main() -> None:
    rows: list[dict] = []
    counts = {"GREEN": 0, "YELLOW": 0, "RED": 0, "ERROR": 0}
    for url in EXTERNAL_URLS:
        try:
            rep = inspect_blink_url(url, simulate=True, allow_network=True)
            light = rep["traffic_light"]
            counts[light] = counts.get(light, 0) + 1
            tx_info = rep.get("transaction_analysis") or {}
            sim = tx_info.get("simulation") or {}
            rows.append(
                {
                    "input_url": url,
                    "resolved_source_url": rep.get("source_url"),
                    "status": "inspected",
                    "verdict": rep["verdict"],
                    "traffic_light": light,
                    "risk_score": rep["risk_score"],
                    "reasons": [r.get("category") for r in (rep.get("reasons") or [])],
                    "text_clean": (rep.get("text_security") or {}).get("clean"),
                    "tx_instructions": len(tx_info.get("instructions") or []),
                    "sol_outflow": (rep.get("summary_metrics") or {}).get("sol_outflow"),
                    "simulation_executed": sim.get("executed"),
                    "simulation_slot": sim.get("slot"),
                    "receipt_scheme": (rep.get("receipt") or {}).get("scheme"),
                }
            )
            print(f"[{light}] {rep['verdict']:7s} score={rep['risk_score']:2d} {url} -> {rep.get('source_url')}")
        except Exception as exc:
            counts["ERROR"] += 1
            rows.append(
                {
                    "input_url": url,
                    "status": "provider_error",
                    "error": str(exc),
                }
            )
            print(f"[ERROR] {url}: {exc}")

    out_path = ROOT / "research" / "live_actions_scan_2026-12-14.json"
    payload = {
        "scanned_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "total_urls": len(EXTERNAL_URLS),
        "summary": counts,
        "results": rows,
    }
    out_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print("Saved:", out_path, "Summary:", counts)


if __name__ == "__main__":
    main()
