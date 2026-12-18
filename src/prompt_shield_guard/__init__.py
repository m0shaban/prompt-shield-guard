"""prompt-shield-guard: Zero-Dependency English & Arabic Prompt Injection Guardrail."""

from .deobfuscator import extract_base64_payloads, normalize_for_detection
from .guard import PromptGuard, RuleMatch, ScanResult
from .rules import DEFAULT_RULES, Rule

__version__ = "0.2.0"
__author__ = "Mohamed Shaban"
__all__ = [
    "DEFAULT_RULES",
    "PromptGuard",
    "Rule",
    "RuleMatch",
    "ScanResult",
    "extract_base64_payloads",
    "normalize_for_detection",
]
