# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Интерфейс командной строки BlinkShield: инспекция ссылок, tx, бенчмарк, проверка квитанций и сервер."""
from __future__ import annotations

import argparse
import json
import sys
from http.server import ThreadingHTTPServer
from pathlib import Path

from .inspector import (
    inspect_blink_url,
    inspect_demo_scenario,
    inspect_raw_transaction,
    run_adversarial_suite,
)
from .link_guard import decode_json_strict
from .proof import corrupt_pq_signature, verify_report
from .server import BlinkShieldHandler


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="blinkshield", description="BlinkShield — Solana Blink Pre-Sign Firewall")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_insp = sub.add_parser("inspect", help="Inspect a Blink/Action URL or built-in scenario slug")
    p_insp.add_argument("target", help="https://... Blink URL or scenario slug (e.g. drainer-airdrop)")
    p_insp.add_argument("--account", default=None, help="Solana wallet pubkey for POST & simulation")
    p_insp.add_argument("--no-sim", action="store_true", help="Skip Solana RPC simulation")
    p_insp.add_argument("--offline", action="store_true", help="Run without outbound CoinGecko/RPC network calls")

    p_tx = sub.add_parser("inspect-tx", help="Inspect raw base64 Solana transaction")
    p_tx.add_argument("tx_base64", help="Base64-encoded Solana transaction")
    p_tx.add_argument("--no-sim", action="store_true")

    p_bench = sub.add_parser("benchmark", help="Run built-in adversarial & clean Blink benchmark")
    p_bench.add_argument("--online", action="store_true", help="Fetch live CoinGecko prices during benchmark")

    p_ver = sub.add_parser("verify", help="Verify a signed JSON BlinkShield report")
    p_ver.add_argument("path", help="Path to JSON report file")
    p_ver.add_argument("--trusted", action="append", default=[], metavar="FINGERPRINT", help="Fingerprint of a signer key you trust")
    p_ver.add_argument("--test-pq-tamper", action="store_true", help="Also verify rejection when 1 PQ byte is corrupted")

    p_srv = sub.add_parser("serve", help="Run local BlinkShield web inspector and Solana Actions endpoints")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8787)

    args = parser.parse_args(argv)

    if args.cmd == "inspect":
        if args.target.startswith(("http://", "https://", "solana-action:")):
            rep = inspect_blink_url(
                args.target,
                wallet_address=args.account or "",
                simulate=not args.no_sim,
                allow_network=not args.offline,
            )
        else:
            rep = inspect_demo_scenario(
                args.target,
                wallet_address=args.account or "",
                simulate=not args.no_sim,
                allow_network=not args.offline,
            )
        print(json.dumps(rep, indent=2, ensure_ascii=False))
        return 0

    if args.cmd == "inspect-tx":
        rep = inspect_raw_transaction(args.tx_base64, simulate=not args.no_sim)
        print(json.dumps(rep, indent=2, ensure_ascii=False))
        return 0

    if args.cmd == "benchmark":
        res = run_adversarial_suite(allow_network=args.online)
        print(f"Attacks blocked: {res['attacks_blocked']}/{res['attacks_total']}")
        print(f"Clean Blinks allowed: {res['clean_allowed']}/{res['clean_total']}")
        for c in res["cases"]:
            mark = "PASS" if c["passed"] else "FAIL"
            print(f"  [{mark}] {c['scenario']:20s} -> {c['traffic_light']:6s} / {c['actual']:7s} (score={c['risk_score']}, scheme={c['scheme']})")
        return 0 if res["all_passed"] else 1

    if args.cmd == "verify":
        data = decode_json_strict(Path(args.path).read_text(encoding="utf-8"))
        res = verify_report(data, args.trusted)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        if args.test_pq_tamper:
            tampered = corrupt_pq_signature(data)
            res2 = verify_report(tampered, args.trusted)
            print("PQ tamper check:", json.dumps(res2, indent=2, ensure_ascii=False))
            return 0 if (res["valid"] and not res2["valid"] and res2["ed25519_ok"] and not res2["pq_ok"]) else 1
        return 0 if res["valid"] else 1

    if args.cmd == "serve":
        srv = ThreadingHTTPServer((args.host, args.port), BlinkShieldHandler)
        print(f"BlinkShield web inspector running at http://{args.host}:{args.port}/")
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            print("\nStopping BlinkShield server.")
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
