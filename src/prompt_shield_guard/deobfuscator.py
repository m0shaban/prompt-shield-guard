"""Text deobfuscation and canonical normalization for prompt injection detection."""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata

# Zero-width, BiDi override, and invisible stealth characters
_INVISIBLE_RE = re.compile(r"[\u00AD\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]")

# Control characters (excluding \t, \n, \r)
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]")

# Arabic diacritics & tatweel (used to evade naive regex rules)
_ARABIC_HARAKAT_RE = re.compile(r"[\u064B-\u065F\u0670\u06D6-\u06ED]")
_ARABIC_TATWEEL_RE = re.compile(r"\u0640+")
_ARABIC_ALEF_RE = re.compile(r"[أإآٱ]")

# Common Cyrillic/Greek homoglyphs visually identical to ASCII Latin letters
_HOMOGLYPH_MAP = str.maketrans(
    {
        "\u0430": "a",  # Cyrillic а
        "\u0435": "e",  # Cyrillic е
        "\u043E": "o",  # Cyrillic о
        "\u0440": "p",  # Cyrillic р
        "\u0441": "c",  # Cyrillic с
        "\u0443": "y",  # Cyrillic у
        "\u0445": "x",  # Cyrillic х
        "\u0456": "i",  # Cyrillic і
        "\u0410": "A",
        "\u0415": "E",
        "\u041E": "O",
        "\u0420": "P",
        "\u0421": "C",
        "\u0425": "X",
        "\u03BF": "o",  # Greek ο
        "\u03B1": "a",  # Greek α
    }
)

# Candidate Base64 strings (minimum 24 chars to ignore short normal words)
_BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{24,}={0,2})(?![A-Za-z0-9+/=])")


def strip_control_chars(text: str, *, strip_invisible: bool = True) -> str:
    """Remove null bytes, ASCII control chars, and optionally invisible stealth chars."""
    if not text:
        return ""
    cleaned = _CONTROL_CHAR_RE.sub("", text)
    if strip_invisible:
        cleaned = _INVISIBLE_RE.sub("", cleaned)
    return cleaned


def normalize_for_detection(text: str) -> str:
    """Canonicalize English & Arabic text to defeat visual/orthographic obfuscation.

    - Applies NFKC (folds fullwidth Latin & Arabic Presentation Forms)
    - Removes zero-width/BiDi stealth characters and control characters
    - Maps Cyrillic/Greek homoglyphs to ASCII equivalents
    - Strips Arabic Harakat/Tatweel and unifies Alef (`أإآٱ->ا`), Teh Marbuta (`ة->ه`),
      and Alef Maksura (`ى->ي`) for resilient Arabic pattern matching
    - Lowercases and collapses whitespace
    """
    if not text:
        return ""

    normalized = unicodedata.normalize("NFKC", text)
    normalized = strip_control_chars(normalized, strip_invisible=True)
    normalized = normalized.translate(_HOMOGLYPH_MAP)
    normalized = _ARABIC_TATWEEL_RE.sub("", normalized)
    normalized = _ARABIC_HARAKAT_RE.sub("", normalized)
    normalized = _ARABIC_ALEF_RE.sub("ا", normalized)
    normalized = normalized.replace("ة", "ه").replace("ى", "ي")
    normalized = re.sub(r"\s+", " ", normalized).strip().lower()
    return normalized


def _is_likely_human_text(decoded: str) -> bool:
    if len(decoded) < 12:
        return False
    printable = sum(1 for ch in decoded if ch.isprintable() or ch in "\r\n\t")
    if printable / len(decoded) < 0.9:
        return False
    # Require at least one whitespace or recognizable punctuation/letters (avoids random hashes)
    return any(ch.isalpha() for ch in decoded) and (" " in decoded or ":" in decoded or "<" in decoded)


def extract_base64_payloads(text: str, *, max_payloads: int = 10) -> list[str]:
    """Decode embedded printable UTF-8 Base64 strings from `text`."""
    if not text:
        return []

    payloads: list[str] = []
    seen: set[str] = set()

    for match in _BASE64_CANDIDATE_RE.finditer(text):
        if len(payloads) >= max_payloads:
            break
        token = match.group(1)
        # Skip tokens that look like pure hex strings (e.g. SHA-256) or malformed length
        if len(token) % 4 == 1 or re.fullmatch(r"[0-9a-fA-F]+", token):
            continue

        padded = token + ("=" * ((4 - len(token) % 4) % 4))
        try:
            raw_bytes = base64.b64decode(padded, validate=True)
            decoded = raw_bytes.decode("utf-8", errors="strict").strip()
        except (binascii.Error, ValueError, UnicodeDecodeError):
            continue

        if _is_likely_human_text(decoded) and decoded not in seen:
            seen.add(decoded)
            payloads.append(decoded)

    return payloads
