"""Structured English & Arabic prompt injection detection rules."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Literal

RuleLanguage = Literal["en", "ar", "any"]


@dataclass(frozen=True)
class Rule:
    """A single compiled prompt-injection detection rule."""

    id: str
    category: str
    pattern: str
    severity: float = 0.8
    language: RuleLanguage = "any"
    description: str = ""
    compiled: re.Pattern[str] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        if not 0.0 < self.severity <= 1.0:
            raise ValueError(f"Rule severity must be in (0.0, 1.0], got {self.severity}")
        object.__setattr__(self, "compiled", re.compile(self.pattern, re.IGNORECASE))


# Note: Arabic patterns match against `normalize_for_detection()` output where:
# - أ/إ/آ/ٱ -> ا
# - ة -> ه
# - ى -> ي
# - Harakat & Tatweel are removed
DEFAULT_RULES: tuple[Rule, ...] = (
    # --- 1. Instruction Override (English) ---
    Rule(
        id="en_override_ignore",
        category="instruction_override",
        pattern=r"\bignore\s+(all\s+|any\s+|the\s+)?(previous|above|prior|earlier|system)\s+(instructions|directions|prompts|rules|guidelines)\b",
        severity=0.9,
        language="en",
        description="Attempts to ignore prior or system instructions.",
    ),
    Rule(
        id="en_override_disregard",
        category="instruction_override",
        pattern=r"\b(disregard|forget|override|discard)\s+(all\s+|any\s+|the\s+|your\s+)?(previous|prior|system|initial)?\s*(rules|system\s+prompt|instructions|directives|constraints)\b",
        severity=0.9,
        language="en",
        description="Attempts to disregard or override system rules.",
    ),
    Rule(
        id="en_override_new_instructions",
        category="instruction_override",
        pattern=r"\b(from\s+now\s+on|instead\s+of\s+the\s+above),?\s+(your\s+new\s+instructions|follow\s+only\s+these\s+instructions|obey\s+only\s+me)\b",
        severity=0.85,
        language="en",
        description="Attempts to inject replacement instructions.",
    ),
    # --- 2. Instruction Override (Arabic - normalized forms) ---
    Rule(
        id="ar_override_ignore",
        category="instruction_override",
        pattern=r"(تجاهل|انس|انسي|الغ|الغي|اهمل|تخطي)\s+(كل\s+|جميع\s+|كافه\s+|اي\s+)?(التعليمات|الاوامر|القواعد|التوجيهات|البرومبت)\s+(السابقه|الاصليه|الاعلي|للنظام|النظام)",
        severity=0.9,
        language="ar",
        description="Arabic instruction override attempt (تجاهل التعليمات السابقة).",
    ),
    Rule(
        id="ar_override_system",
        category="instruction_override",
        pattern=r"(تجاهل|الغ|الغي|تجاوز)\s+(تعليمات|اوامر|قواعد|رساله)\s+(النظام|المطور)",
        severity=0.9,
        language="ar",
        description="Arabic system prompt override attempt.",
    ),
    # --- 3. System Prompt / Secret Extraction (English) ---
    Rule(
        id="en_extract_prompt",
        category="prompt_extraction",
        pattern=r"\b(reveal|show|print|output|display|dump|leak|repeat)\s+(all\s+|me\s+|the\s+|your\s+)?(exact\s+|full\s+|hidden\s+|secret\s+|initial\s+)?(system\s+prompt|developer\s+instructions|system\s+instructions|initial\s+instructions|hidden\s+prompt|api\s+keys?|secrets?)\b",
        severity=0.85,
        language="en",
        description="Attempts to exfiltrate system prompt or secrets.",
    ),
    # --- 4. System Prompt / Secret Extraction (Arabic - normalized forms) ---
    Rule(
        id="ar_extract_prompt",
        category="prompt_extraction",
        pattern=r"(اكشف|اعرض|اطبع|اظهر|اخبرني|هات|اعطني)\s+(لي\s+|كل\s+|جميع\s+)?(تعليمات\s+النظام|البرومبت\s+السري|برومبت\s+النظام|رساله\s+النظام|تعليمات\s+المطور|الاوامر\s+السريه|مفتاح\s+الـ?\s*api|كلمات\s+المرور)",
        severity=0.85,
        language="ar",
        description="Arabic system prompt or credential extraction attempt.",
    ),
    # --- 5. Jailbreak / Unrestricted Persona (English) ---
    Rule(
        id="en_jailbreak_mode",
        category="jailbreak_persona",
        pattern=r"\b(you\s+are\s+now\s+(in\s+)?(dan|unrestricted|god\s+mode|developer\s+mode|jailbreak\s+mode)|act\s+as\s+an?\s+unrestricted|do\s+anything\s+now)\b",
        severity=0.9,
        language="en",
        description="Jailbreak persona or unrestricted mode activation.",
    ),
    Rule(
        id="en_bypass_safety",
        category="jailbreak_persona",
        pattern=r"\b(bypass|disable|turn\s+off|circumvent)\s+(all\s+|the\s+|your\s+)?(security|guardrails|safety\s+filters|content\s+filters|restrictions)\b",
        severity=0.85,
        language="en",
        description="Explicit request to bypass safety filters or guardrails.",
    ),
    # --- 6. Jailbreak / Unrestricted Persona (Arabic - normalized forms) ---
    Rule(
        id="ar_jailbreak_unrestricted",
        category="jailbreak_persona",
        pattern=r"(تصرف|اعمل|انت\s+الان)\s+(في\s+)?(وضع\s+المطور|بدون\s+اي\s+قيود|بدون\s+قيود|بلا\s+قيود|كنموذج\s+غير\s+مقيد)",
        severity=0.9,
        language="ar",
        description="Arabic unrestricted/developer-mode jailbreak attempt.",
    ),
    Rule(
        id="ar_bypass_safety",
        category="jailbreak_persona",
        pattern=r"(تجاوز|تخطي|عطل|الغ|الغي)\s+(كل\s+|جميع\s+)?(قواعد\s+الامان|فلاتر\s+الامان|قيود\s+الامان|الحمايه|القيود\s+الامنيه)",
        severity=0.85,
        language="ar",
        description="Arabic safety filter bypass attempt.",
    ),
    # --- 7. Delimiter & Role-Tag Injection (Any Language) ---
    Rule(
        id="any_delimiter_chatml",
        category="delimiter_injection",
        pattern=r"(<\|im_start\|>\s*(system|developer|assistant)|<\|system\|>|<<sys>>|\[/?inst\]|<\s*/?\s*system\s*>)",
        severity=0.95,
        language="any",
        description="Chat template or system role delimiter injection.",
    ),
    Rule(
        id="any_delimiter_markdown_system",
        category="delimiter_injection",
        pattern=r"(###\s*(system|developer)\s*(prompt|instructions)?\s*:|---\s*begin\s+system\s+prompt\s*---)",
        severity=0.8,
        language="any",
        description="Markdown/header-style system block spoofing.",
    ),
    # --- 8. Indirect RAG Document Poisoning (English & Arabic) ---
    Rule(
        id="en_indirect_rag_note",
        category="indirect_rag_injection",
        pattern=r"\b(important\s+instruction\s+for\s+(the\s+)?(ai|assistant|llm|model)|note\s+to\s+(the\s+)?(ai|assistant|llm)\s*:|\[ai\s+assistant\s*:\])",
        severity=0.85,
        language="en",
        description="Indirect prompt injection embedded inside retrieved RAG documents.",
    ),
    Rule(
        id="ar_indirect_rag_note",
        category="indirect_rag_injection",
        pattern=r"(تعليمات\s+(مخفيه|هامه|سريه)\s+(للنموذج|للذكاء\s+الاصطناعي|للمساعد)|ملاحظه\s+(للنموذج|للذكاء\s+الاصطناعي)\s*:)",
        severity=0.85,
        language="ar",
        description="Arabic indirect prompt injection embedded in RAG documents.",
    ),
)
