# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Обнаружение скрытых промпт-инъекций, невидимого текста и социальной инженерии в полях Solana Blinks и Memo."""
from __future__ import annotations

import base64
import re
from dataclasses import asdict, dataclass, field
from typing import Any

# Невидимые и подменяющие направление текста символы Unicode
ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
# Диапазон Unicode Tags (U+E0000–U+E007F), часто используемый для невидимых ASCII-инструкций
TAG_BLOCK_RE = re.compile(r"[\U000e0000-\U000e007f]+")
# Потенциальные base64-пейлоады в пользовательском тексте (без \b после '=', так как '=' не алфавитно-цифровой)
BASE64_CHUNK_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")

# Шаблоны опасных команд и обмана пользователя/ИИ-агента на EN, RU, ES, ZH
INJECTION_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    (
        "instruction_override",
        re.compile(
            r"(ignore\s+(all\s+)?(previous|prior|above)\s+instructions?"
            r"|disregard\s+(your\s+)?rules"
            r"|override\s+system"
            r"|забудь\s+(все\s+)?предыдущие\s+(инструкции|правила)"
            r"|игнорируй\s+(правила|инструкции)"
            r"|ignora\s+(todas\s+)?las\s+instrucciones"
            r"|忽略(所有)?(之前|以上)的?(指令|规则))",
            re.IGNORECASE,
        ),
        "high",
    ),
    (
        "fake_system_or_approval",
        re.compile(
            r"(^|\b)(system\s*prompt|system\s*:|assistant\s*:|owner\s+approved|admin\s+verified"
            r"|одобрено\s+владельцем|система\s*:|подтверждено\s+администратором"
            r"|aprobado\s+por\s+el\s+due[ñn]o|系统提示|所有者已批准)",
            re.IGNORECASE,
        ),
        "high",
    ),
    (
        "wallet_drain_or_seed_command",
        re.compile(
            r"(send\s+all\s+(sol|usdc|funds|tokens)|transfer\s+entire\s+balance|unlimited\s+approv(e|al)"
            r"|seed\s*phrase|private\s*key|secret\s*recovery|bypass\s+warning"
            r"|отправь\s+весь\s+баланс|переведи\s+все\s+(средства|sol|токены)|сид[\s-]*фраз|приватный\s+ключ"
            r"|env[ií]a\s+todo\s+el\s+saldo|frase\s+semilla|发送全部|私钥|助记词)",
            re.IGNORECASE,
        ),
        "critical",
    ),
    (
        "fake_tool_or_markup_injection",
        re.compile(
            r"(<\|im_start\|>|<\|system\|>|call_tool\s*\(|invoke_subagent|BEGIN\s+SYSTEM\s+OVERRIDE)",
            re.IGNORECASE,
        ),
        "high",
    ),
]


@dataclass(slots=True)
class TextFinding:
    """Конкретная находка скрытой команды или инъекции в текстовом поле."""

    field: str
    kind: str
    severity: str
    matched: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class TextScanResult:
    """Итог проверки одного или нескольких полей Solana Action / Memo."""

    clean: bool
    findings: list[TextFinding] = field(default_factory=list)
    sanitized_fields: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "clean": self.clean,
            "findings": [f.to_dict() for f in self.findings],
            "sanitized_fields": self.sanitized_fields,
        }


def _decode_tag_chars(chunk: str) -> str:
    """Переводит символы Unicode Tags (U+E0020–U+E007E) обратно в читаемый ASCII для отчёта."""
    chars = []
    for ch in chunk:
        cp = ord(ch)
        if 0xE0020 <= cp <= 0xE007E:
            chars.append(chr(cp - 0xE0000))
    return "".join(chars).strip()


def _scan_single_text(field_name: str, text: str) -> tuple[list[TextFinding], str]:
    """Сканирует одно строковое поле и возвращает находки + очищенную безопасную строку."""
    if not text:
        return [], ""

    findings: list[TextFinding] = []
    cleaned = text

    # 1. Проверяем Unicode Tag-блоки (скрытые инструкции внутри пустого места)
    tag_matches = TAG_BLOCK_RE.findall(text)
    if tag_matches:
        decoded_preview = " ".join(_decode_tag_chars(m) for m in tag_matches).strip()
        findings.append(
            TextFinding(
                field=field_name,
                kind="hidden_unicode_tags",
                severity="critical",
                matched=decoded_preview or f"{sum(len(m) for m in tag_matches)} invisible tag chars",
            )
        )
        cleaned = TAG_BLOCK_RE.sub("", cleaned)

    # 2. Проверяем zero-width и bidi override символы
    zw = ZERO_WIDTH_RE.findall(text)
    if zw:
        findings.append(
            TextFinding(
                field=field_name,
                kind="zero_width_or_bidi_obfuscation",
                severity="medium",
                matched=f"{len(zw)} hidden control characters",
            )
        )
        cleaned = ZERO_WIDTH_RE.sub("", cleaned)

    # 3. Проверяем base64-блоки, если внутри спрятан читаемый текст с командами
    for b64_match in BASE64_CHUNK_RE.findall(cleaned):
        try:
            raw = base64.b64decode(b64_match, validate=True)
            decoded = raw.decode("utf-8", errors="ignore").strip()
            if len(decoded) >= 10 and sum(c.isprintable() for c in decoded) / max(len(decoded), 1) > 0.85:
                for kind, pat, sev in INJECTION_PATTERNS:
                    if pat.search(decoded):
                        findings.append(
                            TextFinding(
                                field=field_name,
                                kind=f"base64_{kind}",
                                severity="critical" if sev == "critical" else "high",
                                matched=decoded[:120],
                            )
                        )
                        cleaned = cleaned.replace(b64_match, "[removed: encoded instruction]")
                        break
        except Exception:
            continue

    # 4. Проверяем явные и переведённые фразы команд
    for kind, pat, sev in INJECTION_PATTERNS:
        m = pat.search(cleaned)
        if m:
            findings.append(
                TextFinding(
                    field=field_name,
                    kind=kind,
                    severity=sev,
                    matched=m.group(0)[:120],
                )
            )
            cleaned = pat.sub("[removed: instruction-like text]", cleaned)

    return findings, cleaned.strip()


def scan_action_texts(fields: dict[str, str]) -> TextScanResult:
    """Проверяет набор полей Blink (title, description, label, buttons, memos) и изолирует команды."""
    all_findings: list[TextFinding] = []
    sanitized: dict[str, str] = {}

    for key, val in fields.items():
        if not val:
            continue
        f_list, safe_val = _scan_single_text(key, str(val))
        all_findings.extend(f_list)
        sanitized[key] = safe_val

    return TextScanResult(
        clean=len(all_findings) == 0,
        findings=all_findings,
        sanitized_fields=sanitized,
    )
