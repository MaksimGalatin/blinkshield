# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Единый HTTP-обработчик BlinkShield для локального сервера и Vercel Python Serverless."""
from __future__ import annotations

import json
import os
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from .demos import ACTION_SCENARIOS, DEFAULT_DEMO_USER, get_action_metadata, post_action_transaction
from .inspector import (
    inspect_blink_url,
    inspect_demo_scenario,
    inspect_raw_transaction,
    run_adversarial_suite,
)
from .link_guard import UnsafeLinkError, decode_json_strict, safe_urlopen
from .proof import _derive_keys, corrupt_pq_signature, verify_report

PUBLIC_DIR = Path(__file__).resolve().parent.parent / "public"


def _cors_headers() -> dict[str, str]:
    return {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Methods": "GET, POST, PUT, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type, Authorization, Content-Encoding, Accept-Encoding, X-Action-Version, X-Blockchain-Ids",
        "X-Action-Version": "2.2",
        "X-Blockchain-Ids": "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
    }


from .extras import RateLimiter

LIMITER = RateLimiter(per_minute=int(os.environ.get("BLINKSHIELD_RATE_PER_MIN", "20")))
_LIMITED = {("POST", "/api/inspect"), ("POST", "/api/inspect-batch"), ("POST", "/api/sign-message"), ("GET", "/api/wallet")}
BATCH_MAX = 5


def _telegram_webhook(body_bytes: bytes, secret_header: str, send=None) -> tuple[int, str, bytes]:
    """Вебхук Telegram-бота: Telegram присылает сообщение, мы отвечаем вердиктом. Токен и секрет — только из окружения;
    запрос без верного секрета (заголовок X-Telegram-Bot-Api-Secret-Token) отклоняется."""
    import hmac
    import urllib.request
    token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
    secret = os.environ.get("TELEGRAM_WEBHOOK_SECRET", "").strip()
    if not token or not secret:
        return 503, "application/json; charset=utf-8", b'{"error":"bot not configured"}'
    if not hmac.compare_digest(secret_header or "", secret):
        return 401, "application/json; charset=utf-8", b'{"error":"bad secret"}'
    try:
        upd = decode_json_strict(body_bytes or b"{}")
    except ValueError:
        return 200, "application/json; charset=utf-8", b"{}"
    msg = upd.get("message") or {}
    chat = (msg.get("chat") or {}).get("id")
    if chat is None:
        return 200, "application/json; charset=utf-8", b"{}"
    from .telegram_bot import answer_for
    text = answer_for(msg.get("text") or msg.get("caption") or "", lang=((msg.get("from") or {}).get("language_code") or "en"))
    payload = json.dumps({"chat_id": chat, "text": text, "disable_web_page_preview": True}).encode()
    if send is None:
        req = urllib.request.Request(f"https://api.telegram.org/bot{token}/sendMessage", data=payload, headers={"Content-Type": "application/json"})
        try:
            safe_urlopen(req, timeout=20).read()
        except Exception:
            pass
    else:
        send(payload)
    return 200, "application/json; charset=utf-8", b"{}"


def _route_request(
    method: str,
    raw_path: str,
    body_bytes: bytes,
    host_header: str = "",
    client: str = "",
    secret_header: str = "",
) -> tuple[int, str, bytes]:
    """Чистая маршрутизация запросов — легко тестируется в pytest без подъёма сокета."""
    parsed = urlparse(raw_path)
    path = parsed.path or "/"
    if path == "/api/index":
        qs = parse_qs(parsed.query)
        if qs.get("__path"):
            path = qs["__path"][0]

    if method == "OPTIONS":
        return 204, "application/json", b""

    if client and (method, path) in _LIMITED:   # не больше 20 тяжёлых проверок в минуту с одного адреса
        cost = 1
        if path == "/api/inspect-batch":
            try:
                cost = max(1, min(BATCH_MAX, len(decode_json_strict(body_bytes or b"{}").get("urls") or [])))
            except (ValueError, AttributeError):
                cost = 1
        if not LIMITER.allow(client, cost):
            return 429, "application/json; charset=utf-8", json.dumps(
                {"error": "Too many checks from your address: wait a minute and try again.", "limit_per_minute": LIMITER.per_minute}).encode("utf-8")

    # Статический фронтенд и actions.json при локальном запуске
    if method == "GET" and path in ("/", "/index.html"):
        html_file = PUBLIC_DIR / "index.html"
        if html_file.exists():
            return 200, "text/html; charset=utf-8", html_file.read_bytes()
        return 404, "text/plain; charset=utf-8", b"index.html not found"

    if method == "GET" and path == "/actions.json":
        act_file = PUBLIC_DIR / "actions.json"
        if act_file.exists():
            return 200, "application/json; charset=utf-8", act_file.read_bytes()
        return 200, "application/json; charset=utf-8", json.dumps(
            {"rules": [{"pathPattern": "/actions/*", "apiPath": "/api/actions/*"}]}
        ).encode("utf-8")

    # Проверка здоровья и криптографических возможностей runtime (Ed25519 + ML-DSA-87)
    if method == "GET" and path == "/api/health":
        _, pq_priv, pq_alg = _derive_keys()
        return 200, "application/json; charset=utf-8", json.dumps(
            {
                "status": "ok",
                "service": "BlinkShield",
                "version": "0.1.0",
                "pq_supported": pq_priv is not None,
                "pq_algorithm": pq_alg,
                "default_demo_wallet": DEFAULT_DEMO_USER,
            }
        ).encode("utf-8")

    if method == "GET" and path == "/api/scenarios":
        items = [
            {
                "slug": slug,
                "title": sc["title"],
                "expected_verdict": sc["expected_verdict"],
                "action_path": f"/api/actions/{slug}",
            }
            for slug, sc in ACTION_SCENARIOS.items()
        ]
        return 200, "application/json; charset=utf-8", json.dumps({"scenarios": items}).encode("utf-8")

    # BlinkShield сам как Blink: карточка «проверь ссылку» в ленте X. Ничего не подписывается —
    # POST возвращает external-link (Solana Actions spec) на страницу проверки этой ссылки.
    if path.rstrip("/") == "/api/actions/check":
        site = f"https://{host_header}" if host_header and "localhost" not in host_header and "127.0.0.1" not in host_header else "https://blinkshield.vercel.app"
        if method == "GET":
            meta = {"type": "action", "icon": f"{site}/icon-512.png", "title": "Check a Solana link before you sign",
                    "description": "Paste any Blink, Action or Solana Pay link. BlinkShield decodes what it would make you sign, "
                                   "checks prices and look-alike tokens on CoinGecko and says it in plain words. Read-only.",
                    "label": "Check",
                    "links": {"actions": [{"type": "external-link", "label": "Check this link", "href": "/api/actions/check?url={url}",
                                           "parameters": [{"name": "url", "label": "Paste a Blink or Action URL", "required": True}]}]}}
            return 200, "application/json; charset=utf-8", json.dumps(meta).encode("utf-8")
        if method == "POST":
            target = (parse_qs(urlparse(raw_path).query).get("url") or [""])[0].strip()
            if not target.lower().startswith(("https://", "solana-action:")):
                return 400, "application/json; charset=utf-8", json.dumps({"message": "Paste a link that starts with https:// or solana-action:"}).encode("utf-8")
            from urllib.parse import quote
            return 200, "application/json; charset=utf-8", json.dumps({"type": "external-link", "externalLink": f"{site}/?check={quote(target, safe='')}",
                                                                      "message": "Opening the BlinkShield check"}).encode("utf-8")

    # Живые эндпоинты Solana Actions v2 (/api/actions/<slug>)
    if path.startswith("/api/actions/"):
        slug = path.split("/api/actions/", 1)[1].strip("/")
        if slug not in ACTION_SCENARIOS:
            return 404, "application/json; charset=utf-8", json.dumps({"error": f"Unknown action '{slug}'"}).encode("utf-8")
        if method == "GET":
            base = f"https://{host_header}" if host_header and "localhost" not in host_header and "127.0.0.1" not in host_header else ""
            return 200, "application/json; charset=utf-8", json.dumps(get_action_metadata(slug, base)).encode("utf-8")
        if method == "POST":
            try:
                payload = decode_json_strict(body_bytes.decode("utf-8")) if body_bytes else {}
                acct = str(payload.get("account") or DEFAULT_DEMO_USER)
                res = post_action_transaction(slug, acct)
                return 200, "application/json; charset=utf-8", json.dumps(res).encode("utf-8")
            except Exception as exc:
                return 400, "application/json; charset=utf-8", json.dumps({"error": str(exc)}).encode("utf-8")

    # Парсим JSON тело для POST API
    payload: dict[str, Any] = {}
    if method == "POST":
        try:
            payload = decode_json_strict(body_bytes.decode("utf-8")) if body_bytes else {}
        except Exception:
            return 400, "application/json; charset=utf-8", json.dumps({"error": "Invalid JSON body."}).encode("utf-8")

    if method == "POST" and path == "/api/inspect":
        try:
            scenario = (payload.get("scenario") or "").strip()
            url = (payload.get("url") or "").strip()
            raw_tx = (payload.get("raw_tx") or "").strip()
            wallet = (payload.get("account") or DEFAULT_DEMO_USER).strip()
            simulate = bool(payload.get("simulate", True))
            allow_network = bool(payload.get("allow_network", True))
            self_host = host_header.split(":", 1)[0] if host_header else None

            if scenario:
                report = inspect_demo_scenario(
                    scenario,
                    wallet_address=wallet,
                    simulate=simulate,
                    allow_network=allow_network,
                )
            elif raw_tx:
                report = inspect_raw_transaction(
                    raw_tx,
                    claimed_title=str(payload.get("claimed_title") or ""),
                    claimed_description=str(payload.get("claimed_description") or ""),
                    wallet_address=wallet,
                    simulate=simulate,
                    allow_network=allow_network,
                )
            elif url:
                report = inspect_blink_url(
                    url,
                    wallet_address=wallet,
                    simulate=simulate,
                    allow_network=allow_network,
                    self_host=self_host,
                )
            else:
                return 400, "application/json; charset=utf-8", json.dumps(
                    {"error": "Provide 'url', 'raw_tx', or 'scenario'."}
                ).encode("utf-8")
            return 200, "application/json; charset=utf-8", json.dumps(report, ensure_ascii=False).encode("utf-8")
        except UnsafeLinkError as exc:
            return 400, "application/json; charset=utf-8", json.dumps({"error": str(exc), "blocked_by": "ssrf_link_guard"}).encode("utf-8")
        except Exception as exc:
            return 400, "application/json; charset=utf-8", json.dumps({"error": str(exc)}).encode("utf-8")

    if method == "POST" and path == "/api/inspect-batch":
        urls = [str(u).strip() for u in (payload.get("urls") or []) if str(u).strip()][:BATCH_MAX]
        if not urls:
            return 400, "application/json; charset=utf-8", json.dumps({"error": f"Provide 'urls': up to {BATCH_MAX} links."}).encode("utf-8")
        rows = []
        self_host = host_header.split(":", 1)[0] if host_header else None
        for u in urls:
            try:
                r = inspect_blink_url(u, wallet_address=DEFAULT_DEMO_USER, simulate=True, allow_network=True, self_host=self_host)
                top = next((x for x in r.get("reasons") or [] if x.get("severity") == "critical"), None) or ((r.get("reasons") or [{}])[0])
                rows.append({"url": u, "verdict": r["verdict"], "traffic_light": r["traffic_light"], "risk_score": r.get("risk_score"),
                             "top_reason": top.get("message", ""), "sha256": (r.get("receipt") or {}).get("sha256")})
            except UnsafeLinkError as exc:
                rows.append({"url": u, "verdict": "BLOCK", "traffic_light": "RED", "risk_score": 100, "top_reason": f"Unsafe link: {exc}"})
            except Exception as exc:
                rows.append({"url": u, "verdict": "ERROR", "traffic_light": "GREY", "risk_score": None, "top_reason": str(exc)[:200]})
        return 200, "application/json; charset=utf-8", json.dumps({"results": rows}, ensure_ascii=False).encode("utf-8")

    if method == "POST" and path == "/api/sign-message":
        from .extras import inspect_sign_message
        from .proof import sign_report
        rep = inspect_sign_message(payload.get("message") if payload.get("message") is not None else payload.get("data"),
                                   expected_host=str(payload.get("site") or ""), wallet_address=str(payload.get("account") or ""))
        rep["receipt"] = sign_report(rep)
        return 200, "application/json; charset=utf-8", json.dumps(rep, ensure_ascii=False).encode("utf-8")

    if method == "POST" and path == "/api/telegram":
        return _telegram_webhook(body_bytes, secret_header)

    if method == "POST" and path == "/api/verify":
        try:
            report_obj = payload.get("report") if isinstance(payload.get("report"), dict) else payload
            res = verify_report(report_obj)
            return 200, "application/json; charset=utf-8", json.dumps(res, ensure_ascii=False).encode("utf-8")
        except Exception as exc:
            return 400, "application/json; charset=utf-8", json.dumps({"error": str(exc)}).encode("utf-8")

    if method == "POST" and path == "/api/tamper-pq":
        try:
            report_obj = payload.get("report") if isinstance(payload.get("report"), dict) else payload
            tampered = corrupt_pq_signature(report_obj)
            verification = verify_report(tampered)
            return 200, "application/json; charset=utf-8", json.dumps(
                {"tampered_report": tampered, "verification": verification}, ensure_ascii=False
            ).encode("utf-8")
        except Exception as exc:
            return 400, "application/json; charset=utf-8", json.dumps({"error": str(exc)}).encode("utf-8")

    if method == "GET" and path == "/api/wallet":
        try:
            from .wallet import scan_wallet
            addr = (parse_qs(urlparse(raw_path).query).get("address") or [""])[0]
            if not addr and "__path" in raw_path:  # маршрут через /api/index на Vercel: адрес в исходной строке запроса
                addr = (parse_qs(urlparse(raw_path).query).get("address") or [""])[0]
            res = scan_wallet(addr)
            return 200, "application/json; charset=utf-8", json.dumps(res, ensure_ascii=False).encode("utf-8")
        except Exception as exc:
            return 400, "application/json; charset=utf-8", json.dumps({"error": str(exc)[:200]}).encode("utf-8")

    if method == "GET" and path == "/api/benchmark":
        suite = run_adversarial_suite(allow_network=False)
        return 200, "application/json; charset=utf-8", json.dumps(suite, ensure_ascii=False).encode("utf-8")

    return 404, "application/json; charset=utf-8", json.dumps({"error": f"Route not found: {path}"}).encode("utf-8")


class BlinkShieldHandler(BaseHTTPRequestHandler):
    """Стандартный HTTPHandler, совместимый и с локальным сервером, и с Vercel Serverless."""

    def _handle(self, method: str) -> None:
        length = int(self.headers.get("Content-Length") or "0")
        body = self.rfile.read(min(length, 1_048_576)) if length > 0 else b""
        host_hdr = self.headers.get("Host") or ""
        fwd = (self.headers.get("X-Real-IP") or self.headers.get("X-Forwarded-For") or "").split(",")[0].strip()
        client = fwd or (self.client_address[0] if self.client_address else "")
        status, ctype, content = _route_request(method, self.path, body, host_hdr, client, self.headers.get("X-Telegram-Bot-Api-Secret-Token") or "")
        self.send_response(status)
        if status == 429:
            self.send_header("Retry-After", "60")
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(content)))
        for k, v in _cors_headers().items():
            self.send_header(k, v)
        self.end_headers()
        if content:
            self.wfile.write(content)

    def do_GET(self) -> None:
        self._handle("GET")

    def do_POST(self) -> None:
        self._handle("POST")

    def do_OPTIONS(self) -> None:
        self._handle("OPTIONS")

    def log_message(self, format: str, *args: Any) -> None:
        # Подавляем лишний шум в stdout при запусках тестов и CLI
        if os.environ.get("BLINKSHIELD_HTTP_LOG") == "1":
            super().log_message(format, *args)
