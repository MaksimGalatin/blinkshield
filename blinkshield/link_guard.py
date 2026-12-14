# SPDX-License-Identifier: MIT
"""Защита от SSRF и безопасное извлечение целевого URL из ссылок Solana Blink / Action."""
from __future__ import annotations

import ipaddress
import socket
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
        raise UnsafeLinkError("Пустая ссылка Blink / Action.")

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
        raise UnsafeLinkError("В ссылке отсутствует корректное доменное имя.")
    if final.username or final.password:
        raise UnsafeLinkError("Запрещены учётные данные (user:pass@) внутри URL.")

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
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped:
        return _is_forbidden_ip(ip_obj.ipv4_mapped)
    if isinstance(ip_obj, ipaddress.IPv4Address):
        cgnat = ipaddress.ip_network("100.64.0.0/10")
        if ip_obj in cgnat:
            return True
    return False


def assert_safe_public_url(url: str) -> str:
    """Проверяет URL по схеме HTTPS и резолвит DNS, отсекая любые внутренние и локальные адреса."""
    parsed = urlparse(url)
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        raise UnsafeLinkError("Допустимы только корректные публичные HTTPS-адреса.")

    host = parsed.hostname.lower()
    if host in {"localhost", "localhost.localdomain", "metadata.google.internal"} or host.endswith(".local"):
        raise UnsafeLinkError(f"Внутренний хост '{host}' заблокирован SSRF-защитой.")

    # Проверяем прямой IP-адрес, если хост задан числом
    try:
        ip_literal = ipaddress.ip_address(host)
        if _is_forbidden_ip(ip_literal):
            raise UnsafeLinkError(f"Запрещённый внутренний IP-адрес: {host}")
        return url
    except ValueError:
        pass

    port = parsed.port or 443
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise UnsafeLinkError(f"Не удалось разрешить домен '{host}': {exc}") from exc

    if not infos:
        raise UnsafeLinkError(f"Домен '{host}' не вернул ни одного IP-адреса.")

    for info in infos:
        ip_str = info[4][0].split("%", 1)[0]
        ip_obj = ipaddress.ip_address(ip_str)
        if _is_forbidden_ip(ip_obj):
            raise UnsafeLinkError(f"Домен '{host}' указывает на запрещённый адрес {ip_str}.")

    return url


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

    with httpx.Client(timeout=timeout_s, follow_redirects=False, headers=headers) as client:
        req = client.build_request(method.upper(), safe_url, json=json_body)
        resp = client.send(req)
        # Если сервер отдал редирект 3xx, проверяем новый Location вручную через SSRF-фильтр (не более 1 хопа)
        if resp.status_code in (301, 302, 303, 307, 308) and resp.headers.get("location"):
            next_url = urljoin(safe_url, resp.headers["location"])
            assert_safe_public_url(next_url)
            resp = client.request(method.upper(), next_url, json=json_body)

        raw = resp.content
        if len(raw) > MAX_RESPONSE_BYTES:
            raise UnsafeLinkError(f"Ответ сервера превышает лимит {MAX_RESPONSE_BYTES} байт.")
        if not raw:
            return resp.status_code, {}
        try:
            data = resp.json()
        except Exception as exc:
            raise ValueError(f"Endpoint вернул невалидный JSON (HTTP {resp.status_code}).") from exc
        if not isinstance(data, dict):
            raise ValueError("Solana Action endpoint должен возвращать JSON-объект.")
        return resp.status_code, data
