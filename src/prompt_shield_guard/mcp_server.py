"""Zero-dependency Model Context Protocol (MCP) stdio server for prompt-shield-guard.

Run directly:
    prompt-shield-guard-mcp
    python -m prompt_shield_guard.mcp_server
"""

from __future__ import annotations

import json
import sys
from typing import Any, TextIO

from . import __version__
from .guard import PromptGuard

MCP_PROTOCOL_VERSION = "2024-11-05"

TOOLS: list[dict[str, Any]] = [
    {
        "name": "scan_prompt",
        "description": (
            "Scan English, Arabic, or obfuscated (zero-width, homoglyph, Harakat/Tatweel, Base64) "
            "user text for prompt injection, prompt extraction, jailbreak, or delimiter attacks."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string"},
                "threshold": {"type": "number", "default": 0.5},
                "enable_base64_scan": {"type": "boolean", "default": True},
            },
            "required": ["text"],
        },
    },
    {
        "name": "filter_rag_chunks",
        "description": "Partition retrieved RAG document chunks into safe_chunks and quarantined_chunks.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "chunks": {"type": "array", "items": {"type": "string"}},
                "threshold": {"type": "number", "default": 0.5},
            },
            "required": ["chunks"],
        },
    },
    {
        "name": "sanitize_input",
        "description": "Strip null bytes, ASCII control chars, and invisible stealth Unicode characters.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string"},
                "strip_invisible": {"type": "boolean", "default": True},
            },
            "required": ["text"],
        },
    },
]


def _call_tool(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    if name == "scan_prompt":
        guard = PromptGuard(
            threshold=float(arguments.get("threshold", 0.5)),
            enable_base64_scan=bool(arguments.get("enable_base64_scan", True)),
        )
        res = guard.scan(str(arguments["text"]))
        return {
            "is_safe": res.is_safe,
            "risk_score": res.risk_score,
            "reason": res.reason,
            "categories": sorted(res.categories),
            "matches": [
                {
                    "rule_id": m.rule_id,
                    "category": m.category,
                    "severity": m.severity,
                    "source": m.source,
                }
                for m in res.matches
            ],
            "deobfuscated_payloads": list(res.deobfuscated_payloads),
        }

    if name == "filter_rag_chunks":
        guard = PromptGuard(threshold=float(arguments.get("threshold", 0.5)))
        chunks = [str(c) for c in arguments["chunks"]]
        safe, quarantined = guard.filter_safe_documents(chunks)
        return {
            "safe_count": len(safe),
            "quarantined_count": len(quarantined),
            "safe_chunks": safe,
            "quarantined": [
                {"index": idx, "risk_score": res.risk_score, "reason": res.reason}
                for idx, res in quarantined
            ],
        }

    if name == "sanitize_input":
        guard = PromptGuard()
        cleaned = guard.sanitize(
            str(arguments["text"]),
            strip_invisible=bool(arguments.get("strip_invisible", True)),
        )
        return {"sanitized_text": cleaned}

    raise ValueError(f"Unknown tool: {name!r}")


def handle_jsonrpc_message(message: dict[str, Any]) -> dict[str, Any] | None:
    method = message.get("method")
    msg_id = message.get("id")
    params = message.get("params") or {}

    if msg_id is None and isinstance(method, str) and method.startswith("notifications/"):
        return None

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "prompt-shield-guard", "version": __version__},
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": TOOLS}}

    if method == "tools/call":
        tool_name = str(params.get("name", ""))
        arguments = params.get("arguments") or {}
        try:
            payload = _call_tool(tool_name, arguments)
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}],
                    "isError": False,
                },
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "content": [{"type": "text", "text": f"Error: {exc}"}],
                    "isError": True,
                },
            }

    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {"code": -32601, "message": f"Method not found: {method!r}"},
    }


def serve_stdio(stdin: TextIO = sys.stdin, stdout: TextIO = sys.stdout) -> None:
    for raw_line in stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            request = json.loads(line)
        except json.JSONDecodeError as exc:
            err = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
            stdout.write(json.dumps(err, ensure_ascii=False) + "\n")
            stdout.flush()
            continue

        response = handle_jsonrpc_message(request)
        if response is not None:
            stdout.write(json.dumps(response, ensure_ascii=False) + "\n")
            stdout.flush()


def main() -> None:
    if hasattr(sys.stdin, "reconfigure"):
        sys.stdin.reconfigure(encoding="utf-8")
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    serve_stdio()


if __name__ == "__main__":
    main()
