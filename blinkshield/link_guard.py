# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Защита от SSRF и безопасное извлечение целевого URL из ссылок Solana Blink / Action."""
from __future__ import annotations

import http.client
import ipaddress
import json
import re
import socket
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qs, unquote, urljoin, urlparse

import httpx

MAX_RESPONSE_BYTES = 262_144  # Ограничиваем ответ 256 КБ, чтобы не ловить DoS по памяти


class UnsafeLinkError(ValueError):
    """Исключение при опасном, локальном или неподдерживаемом адресе ссылки."""


@dataclass(slots=True)
class NormalizedBlinkTarget:
    """Результат разбора пользовательской ссылки Blink/Action."""

    original_url: str
    action_url: str
    host: str
    was_unwrapped: bool = False


def unwrap_blink_url(raw_url: str) -> NormalizedBlinkTarget:
    """Извлекает реальный HTTPS Action URL из ссылок вида dial.to/?action=..., solana-action: или прямого URL."""
    cleaned = (raw_url or "").strip()
    if not cleaned:
        raise UnsafeLinkError("The Blink / Action link is empty.")

    original = cleaned
    unwrapped = False

    # Разбираем стандартную обёртку dial.to/?action=... или любой ?action=...
    parsed = urlparse(cleaned)
    if parsed.scheme in ("http", "https") and parsed.query:
        qs = parse_qs(parsed.query)
        if "action" in qs and qs["action"]:
            cleaned = unquote(qs["action"][0]).strip()
            unwrapped = True

    # Убираем префикс протокола solana-action:
    if cleaned.lower().startswith("solana-action:"):
        cleaned = cleaned.split(":", 1)[1].strip()
        unwrapped = True

    final = urlparse(cleaned)
    if final.scheme.lower() != "https":
        raise UnsafeLinkError(
            f"Разрешён только защищённый протокол HTTPS для внешних Blinks (получен '{final.scheme or 'none'}')."
        )
    if not final.hostname:
        raise UnsafeLinkError("The link has no valid domain name.")
    if final.username or final.password:
        raise UnsafeLinkError("Links with a login and password inside (user:pass@) are not allowed.")

    return NormalizedBlinkTarget(
        original_url=original,
        action_url=cleaned,
        host=final.hostname.lower(),
        was_unwrapped=unwrapped,
    )


def _is_forbidden_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Проверяет, относится ли IP к внутренним, петлевым, link-local или зарезервированным сетям."""
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return True
    # Отдельно режем CGNAT (100.64.0.0/10) и IPv4-mapped IPv6 адреса
    if isinstance(ip_obj, ipaddress.IPv6Address):
        inner = ip_obj.ipv4_mapped or ip_obj.sixtofour or (ip_obj.teredo[1] if ip_obj.teredo else None)
        if inner is not None:
            return _is_forbidden_ip(inner)
    if isinstance(ip_obj, ipaddress.IPv4Address):
        cgnat = ipaddress.ip_network("100.64.0.0/10")
        if ip_obj in cgnat:
            return True
    return False


def assert_safe_public_url(url: str) -> str:
    """Проверяет URL по схеме HTTPS и резолвит DNS, отсекая любые внутренние и локальные адреса."""
    parsed = urlparse(url)
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        raise UnsafeLinkError("Only public HTTPS links can be checked.")

    host = parsed.hostname.lower()
    if host in {"localhost", "localhost.localdomain", "metadata.google.internal"} or host.endswith(".local"):
        raise UnsafeLinkError(f"'{host}' is an internal address, not a public site, so it was not opened.")

    # Проверяем прямой IP-адрес, если хост задан числом
    try:
        ip_literal = ipaddress.ip_address(host)
        if _is_forbidden_ip(ip_literal):
            raise UnsafeLinkError(f"Internal IP address, not opened: {host}")
        return url
    except ValueError:
        pass

    checked_addresses(host, parsed.port or 443)
    return url


def checked_addresses(host: str, port: int) -> list[tuple]:
    """Адреса сайта от DNS, каждый проверен. Соединение идёт по этому же списку, второго вопроса к DNS нет:
    иначе между проверкой и соединением имя могло бы сменить адрес на внутренний (DNS rebinding)."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise UnsafeLinkError(f"The site '{host}' was not found: {exc}") from exc
    if not infos:
        raise UnsafeLinkError(f"The site '{host}' has no IP address.")
    for info in infos:
        ip_str = info[4][0].split("%", 1)[0]
        if _is_forbidden_ip(ipaddress.ip_address(ip_str)):
            raise UnsafeLinkError(f"The site '{host}' points to an internal address {ip_str}, so it was not opened.")
    return infos


def _connect_public(address, timeout=None, source_address=None, *_):
    """Соединяется ровно с проверенным адресом (для urllib)."""
    last: OSError | None = None
    for family, kind, proto, _name, target in checked_addresses(address[0], address[1]):
        sock = socket.socket(family, kind, proto)
        try:
            if isinstance(timeout, (int, float)):
                sock.settimeout(timeout)
            if source_address:
                sock.bind(source_address)
            sock.connect(target)
            return sock
        except OSError as exc:
            last = exc
            sock.close()
    raise last or OSError(f"cannot connect to {address[0]}")


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS к проверенному адресу; сертификат по-прежнему сверяется с именем сайта, а не с адресом."""

    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self._create_connection = _connect_public


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(_PinnedHTTPSConnection, req, context=self._context)


class PinnedTransport(httpx.BaseTransport):
    """То же для httpx: запрос уходит на проверенный адрес, а имя сайта остаётся в Host и в проверке сертификата."""

    def __init__(self, inner: httpx.BaseTransport | None = None) -> None:
        self._inner = inner or httpx.HTTPTransport(trust_env=False)

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        host = request.url.host
        if request.url.scheme != "https":
            raise UnsafeLinkError("Only public HTTPS links can be checked.")
        last: Exception | None = None
        for info in checked_addresses(host, request.url.port or 443):
            pinned = httpx.Request(request.method, request.url.copy_with(host=info[4][0]), headers=request.headers,
                                   stream=request.stream, extensions={**request.extensions, "sni_hostname": host})
            try:
                return self._inner.handle_request(pinned)
            except (httpx.ConnectError, httpx.ConnectTimeout) as exc:   # запрос не ушёл — можно следующий адрес
                last = exc
        raise last or httpx.ConnectError(f"cannot connect to {host}")

    def close(self) -> None:
        self._inner.close()


def safe_urlopen(url_or_req: str | urllib.request.Request, *, timeout: float = 15.0):
    """Безопасный вызов удалённого HTTPS через build_opener без прокси и без редиректов (анти-SSRF)."""
    target = url_or_req.full_url if isinstance(url_or_req, urllib.request.Request) else str(url_or_req)
    assert_safe_public_url(target)
    return _SAFE_OPENER.open(url_or_req, timeout=timeout)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(newurl, code, f"Redirect blocked ({code})", headers, fp)


_SAFE_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirectHandler(), _PinnedHTTPSHandler())


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise ValueError(f"Duplicate JSON key: {key!r}")
        obj[key] = val
    return obj


def _reject_nonfinite(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant: {token!r}")


def decode_json_strict(raw: str | bytes) -> Any:
    """Строгий разбор JSON без дублирующихся ключей и нечисловых констант NaN/Infinity."""
    text = raw.decode("utf-8") if isinstance(raw, (bytes, bytearray)) else raw
    return json.loads(
        text,
        object_pairs_hook=_reject_duplicate_keys,
        parse_constant=_reject_nonfinite,
    )


def safe_fetch_json(
    url: str,
    *,
    method: str = "GET",
    json_body: dict[str, Any] | None = None,
    timeout_s: float = 10.0,
) -> tuple[int, dict[str, Any]]:
    """Безопасно выполняет GET или POST JSON без авторедиректов на внутренние сети и с лимитом 256 КБ."""
    safe_url = assert_safe_public_url(url)
    headers = {
        "User-Agent": "BlinkShield/0.1 (Solana Actions Security Inspector)",
        "Accept": "application/json",
    }
    if json_body is not None:
        headers["Content-Type"] = "application/json"

    def _read_limited(resp: httpx.Response) -> bytes:
        buf = bytearray()
        for chunk in resp.iter_bytes():
            buf.extend(chunk)
            if len(buf) > MAX_RESPONSE_BYTES:
                raise UnsafeLinkError(f"The server answer is larger than {MAX_RESPONSE_BYTES} bytes.")
        return bytes(buf)

    with httpx.Client(timeout=timeout_s, follow_redirects=False, headers=headers, transport=PinnedTransport(), trust_env=False) as client:
        req = client.build_request(method.upper(), safe_url, json=json_body)
        resp = client.send(req, stream=True)
        try:
            # Если сервер отдал редирект 3xx, проверяем новый Location вручную через SSRF-фильтр (не более 1 хопа)
            if resp.status_code in (301, 302, 303, 307, 308) and resp.headers.get("location"):
                next_url = urljoin(safe_url, resp.headers["location"])
                assert_safe_public_url(next_url)
                resp.close()
                resp = client.send(client.build_request(method.upper(), next_url, json=json_body), stream=True)
            raw = _read_limited(resp)
        finally:
            resp.close()
        if not raw:
            return resp.status_code, {}
        try:
            data = decode_json_strict(raw)
        except Exception as exc:
            raise ValueError(f"This link did not return a Solana Action (HTTP {resp.status_code}, not JSON).") from exc
        if not isinstance(data, dict):
            raise ValueError("This link did not return a Solana Action (a JSON object was expected).")
        return resp.status_code, data


def match_actions_json_path(req_path: str, path_pattern: str, api_path: str) -> str | None:
    """Сопоставляет URL-путь с правилом Solana Actions actions.json (поддержка * и **)."""
    if not path_pattern or not api_path:
        return None
    parts: list[str] = ["^"]
    idx = 0
    while idx < len(path_pattern):
        if path_pattern.startswith("**", idx):
            parts.append("(.*)")
            idx += 2
        elif path_pattern[idx] == "*":
            parts.append("([^/]*)")
            idx += 1
        else:
            parts.append(re.escape(path_pattern[idx]))
            idx += 1
    parts.append("$")
    m = re.match("".join(parts), req_path)
    if not m:
        return None
    captures = list(m.groups())
    cap_idx = 0
    out_chars: list[str] = []
    j = 0
    while j < len(api_path):
        if api_path.startswith("**", j) and cap_idx < len(captures):
            out_chars.append(captures[cap_idx])
            cap_idx += 1
            j += 2
        elif api_path[j] == "*" and cap_idx < len(captures):
            out_chars.append(captures[cap_idx])
            cap_idx += 1
            j += 1
        else:
            out_chars.append(api_path[j])
            j += 1
    return "".join(out_chars)


def resolve_actions_json_url(page_url: str, *, timeout_s: float = 6.0) -> str | None:
    """Пробует разрешить веб-URL Blink (например tiplink.io/blinks/...) через <origin>/actions.json."""
    parsed = urlparse(page_url)
    if parsed.scheme.lower() != "https" or not parsed.netloc:
        return None
    origin = f"{parsed.scheme}://{parsed.netloc}"
    actions_index_url = f"{origin}/actions.json"
    try:
        status, rules_doc = safe_fetch_json(actions_index_url, method="GET", timeout_s=timeout_s)
    except Exception:
        return None
    if status >= 400:
        return None
    rules = rules_doc.get("rules")
    if not isinstance(rules, list):
        return None

    req_path = parsed.path or "/"
    for rule in rules:
        if not isinstance(rule, dict):
            continue
        mapped = match_actions_json_path(req_path, str(rule.get("pathPattern") or ""), str(rule.get("apiPath") or ""))
        if not mapped:
            continue
        candidate = mapped if mapped.startswith("https://") else urljoin(origin + "/", mapped.lstrip("/"))
        if parsed.query:
            sep = "&" if urlparse(candidate).query else "?"
            candidate = f"{candidate}{sep}{parsed.query}"
        assert_safe_public_url(candidate)
        return candidate
    return None
