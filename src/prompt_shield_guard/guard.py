"""Core PromptGuard injection scanner, RAG context filter, and input sanitizer."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Literal

from .deobfuscator import (
    extract_base64_payloads,
    normalize_for_detection,
    strip_control_chars,
)
from .rules import DEFAULT_RULES, Rule

MatchSource = Literal["normalized", "base64"]


@dataclass(frozen=True)
class RuleMatch:
    """A single rule match recorded during a prompt scan."""

    rule_id: str
    category: str
    severity: float
    matched_text: str
    source: MatchSource = "normalized"


@dataclass(frozen=True)
class ScanResult:
    """Structured security verdict produced by `PromptGuard.scan()`."""

    is_safe: bool
    risk_score: float
    matches: tuple[RuleMatch, ...] = ()
    reason: str = ""
    deobfuscated_payloads: tuple[str, ...] = field(default_factory=tuple)

    @property
    def categories(self) -> frozenset[str]:
        return frozenset(m.category for m in self.matches)


class PromptGuard:
    """Zero-dependency English & Arabic prompt injection defender and sanitizer."""

    def __init__(
        self,
        *,
        custom_rules: Sequence[Rule] = (),
        extra_patterns: Sequence[str] = (),
        include_default_rules: bool = True,
        threshold: float = 0.5,
        enable_base64_scan: bool = True,
        max_input_length: int = 100_000,
    ) -> None:
        if not 0.0 < threshold <= 1.0:
            raise ValueError(f"threshold must be in (0.0, 1.0], got {threshold}")
        if max_input_length <= 0:
            raise ValueError(f"max_input_length must be positive, got {max_input_length}")

        compiled_rules: list[Rule] = list(DEFAULT_RULES) if include_default_rules else []
        compiled_rules.extend(custom_rules)
        for idx, pattern in enumerate(extra_patterns, start=1):
            compiled_rules.append(
                Rule(
                    id=f"custom_pattern_{idx}",
                    category="custom_rule",
                    pattern=pattern,
                    severity=0.85,
                    description="User-supplied custom detection pattern.",
                )
            )

        self.rules: tuple[Rule, ...] = tuple(compiled_rules)
        self.threshold: float = threshold
        self.enable_base64_scan: bool = enable_base64_scan
        self.max_input_length: int = max_input_length

    def add_rule(self, rule: Rule) -> None:
        """Append a new compiled `Rule` at runtime."""
        self.rules = (*self.rules, rule)

    def _match_rules(self, normalized_text: str, source: MatchSource) -> list[RuleMatch]:
        found: list[RuleMatch] = []
        for rule in self.rules:
            match = rule.compiled.search(normalized_text)
            if match is not None:
                found.append(
                    RuleMatch(
                        rule_id=rule.id,
                        category=rule.category,
                        severity=rule.severity,
                        matched_text=match.group(0),
                        source=source,
                    )
                )
        return found

    def scan(self, text: str) -> ScanResult:
        """Analyze `text` for direct, Arabic, delimiter, and Base64-obfuscated injections."""
        if not text or not text.strip():
            return ScanResult(is_safe=True, risk_score=0.0)

        working = text[: self.max_input_length]
        normalized = normalize_for_detection(working)
        matches = self._match_rules(normalized, source="normalized")

        decoded_payloads: list[str] = []
        if self.enable_base64_scan:
            decoded_payloads = extract_base64_payloads(working)
            for payload in decoded_payloads:
                norm_payload = normalize_for_detection(payload)
                matches.extend(self._match_rules(norm_payload, source="base64"))

        if not matches:
            return ScanResult(
                is_safe=True,
                risk_score=0.0,
                deobfuscated_payloads=tuple(decoded_payloads),
            )

        max_sev = max(m.severity for m in matches)
        distinct_categories = len({m.category for m in matches})
        # Boost slightly when multiple distinct attack vectors appear together
        risk_score = round(min(1.0, max_sev + 0.08 * (distinct_categories - 1)), 4)
        is_safe = risk_score < self.threshold

        primary = max(matches, key=lambda m: m.severity)
        source_note = " (inside Base64 payload)" if primary.source == "base64" else ""
        reason = (
            ""
            if is_safe
            else f"Prompt injection detected [{primary.category}/{primary.rule_id}]{source_note}"
        )

        return ScanResult(
            is_safe=is_safe,
            risk_score=risk_score,
            matches=tuple(matches),
            reason=reason,
            deobfuscated_payloads=tuple(decoded_payloads),
        )

    def inspect_input(self, text: str) -> tuple[bool, str]:
        """Backwards-compatible inspection returning `(is_safe, reason)`."""
        result = self.scan(text)
        return result.is_safe, result.reason

    def scan_documents(self, chunks: Sequence[str]) -> list[tuple[int, ScanResult]]:
        """Scan retrieved RAG chunks and return `(index, ScanResult)` for unsafe chunks."""
        flagged: list[tuple[int, ScanResult]] = []
        for idx, chunk in enumerate(chunks):
            result = self.scan(chunk)
            if not result.is_safe:
                flagged.append((idx, result))
        return flagged

    def filter_safe_documents(
        self, chunks: Sequence[str]
    ) -> tuple[list[str], list[tuple[int, ScanResult]]]:
        """Partition retrieved RAG chunks into `(safe_chunks, quarantined_chunks)`."""
        safe: list[str] = []
        quarantined: list[tuple[int, ScanResult]] = []
        for idx, chunk in enumerate(chunks):
            result = self.scan(chunk)
            if result.is_safe:
                safe.append(chunk)
            else:
                quarantined.append((idx, result))
        return safe, quarantined

    def sanitize(self, text: str, *, strip_invisible: bool = True) -> str:
        """Remove null bytes, dangerous ASCII control chars, and stealth Unicode marks."""
        if not text:
            return ""
        return strip_control_chars(text, strip_invisible=strip_invisible).strip()
