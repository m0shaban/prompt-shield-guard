# Changelog

All notable changes to `prompt-shield-guard` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.0] - 2026-12-20

### Added
- Zero-dependency MCP (`stdio` JSON-RPC 2.0) server (`prompt_shield_guard.mcp_server`) and `prompt-shield-guard-mcp` CLI entry point exposing `scan_prompt`, `filter_rag_chunks`, and `sanitize_input`.
- End-to-end subprocess stdio MCP server test suite (`tests/test_mcp_server.py`).

## [0.2.0] - 2026-12-18

### Added
- Bilingual English + Arabic prompt injection rule engine (`rules.py`) across 5 categories: `instruction_override`, `prompt_extraction`, `jailbreak_persona`, `delimiter_injection`, and `indirect_rag_injection`.
- Pre-scan deobfuscation (`deobfuscator.py`): strips zero-width/BiDi stealth chars, normalizes Arabic Harakat/Tatweel/Alef/Teh Marbuta/Alef Maksura, folds NFKC fullwidth characters and Cyrillic/Greek homoglyphs, and decodes embedded Base64 payloads.
- Structured `scan() -> ScanResult` with bounded `risk_score`, per-rule `RuleMatch`, and `deobfuscated_payloads` while preserving backwards-compatible `inspect_input()`.
- Custom rule injection (`custom_rules`, `extra_patterns`, `add_rule()`, configurable `threshold`).
- RAG context screening helpers: `scan_documents()` and `filter_safe_documents()`.
- Quickstart example (`examples/quickstart_guard.py`), labeled 40-case benchmark (`benchmarks/run_benchmark.py`), and strict CI (`ruff`, `mypy`, `pytest`, `build`).

### Changed
- Removed unused `pydantic` runtime dependency — package is now 100% zero-dependency pure Python.
- Removed redundant `setup.py` in favor of PEP 621/639 `pyproject.toml`.

## [0.1.0] - 2026-08-10

### Added
- Initial package scaffold with 8 English regex patterns and control-character `sanitize()`.
