"""Zero-dependency Model Context Protocol (MCP) JSON-RPC 2.0 firewall adapter for TreasuryGuard."""

from __future__ import annotations

import json
import sys
from typing import Any

from .policy_engine import TreasuryGuard, _coerce_scalar_text

MCP_PROTOCOL_VERSION = "2024-11-05"

MCP_TOOLS: list[dict[str, Any]] = [
    {
        "name": "propose_vendor_payout",
        "description": "Evaluate an AI finance agent payout proposal against deterministic TreasuryGuard policies and append to the SHA-256 audit ledger.",
        "inputSchema": {
            "type": "object",
            "required": ["vendor_id", "vendor_name", "invoice_no", "amount", "currency", "destination_account"],
            "properties": {
                "tx_id": {"type": "string"},
                "agent_id": {"type": "string"},
                "vendor_id": {"type": "string"},
                "vendor_name": {"type": "string"},
                "invoice_no": {"type": "string"},
                "amount": {"type": ["string", "number"]},
                "currency": {"type": "string"},
                "destination_account": {"type": "string"},
                "jurisdiction": {"type": "string"},
                "memo": {"type": "string"},
                "invoice_text": {"type": "string"},
            },
        },
    },
    {
        "name": "simulate_vendor_payout",
        "description": "Run a side-effect-free dry-run TreasuryGuard policy check without mutating the ledger, velocity counters, or approval queue.",
        "inputSchema": {
            "type": "object",
            "required": ["vendor_id", "vendor_name", "invoice_no", "amount", "currency", "destination_account"],
            "properties": {
                "tx_id": {"type": "string"},
                "agent_id": {"type": "string"},
                "vendor_id": {"type": "string"},
                "vendor_name": {"type": "string"},
                "invoice_no": {"type": "string"},
                "amount": {"type": ["string", "number"]},
                "currency": {"type": "string"},
                "destination_account": {"type": "string"},
                "jurisdiction": {"type": "string"},
                "memo": {"type": "string"},
                "invoice_text": {"type": "string"},
            },
        },
    },
    {
        "name": "list_pending_approvals",
        "description": "List payouts currently held for CFO/Controller dual approval.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "verify_audit_chain",
        "description": "Verify integrity of the append-only SHA-256 TreasuryGuard audit chain from genesis to head.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "resolve_dual_approval",
        "description": "Approve or reject a held payout while enforcing Maker-Checker Segregation of Duties (TG-SOD-001).",
        "inputSchema": {
            "type": "object",
            "required": ["tx_id", "approver_id", "action"],
            "properties": {
                "tx_id": {"type": "string"},
                "approver_id": {"type": "string"},
                "action": {"type": "string", "enum": ["APPROVE", "REJECT"]},
            },
        },
    },
    {
        "name": "get_audit_summary",
        "description": "Return TreasuryGuard policy telemetry, blocked/rejected USD totals, pending count, and SHA-256 chain status.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


def _rpc_result(req_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _rpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def handle_mcp_request(guard: TreasuryGuard, msg: dict[str, Any]) -> dict[str, Any] | None:
    """Process a single MCP JSON-RPC 2.0 message against a TreasuryGuard instance."""
    if msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method"), str):
        return _rpc_error(msg.get("id"), -32600, "Invalid JSON-RPC 2.0 request")

    method = msg["method"]
    req_id = msg.get("id")
    raw_params = msg.get("params")
    if raw_params is not None and not isinstance(raw_params, dict):
        return _rpc_error(req_id, -32602, "Invalid params: expected object")
    params = raw_params or {}

    if method == "notifications/initialized":
        return None

    if method == "initialize":
        return _rpc_result(
            req_id,
            {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "treasury-guard-mcp", "version": "0.10.0"},
            },
        )

    if method == "tools/list":
        return _rpc_result(req_id, {"tools": MCP_TOOLS})

    if method == "tools/call":
        tool_name = params.get("name")
        if not isinstance(tool_name, str) or not tool_name.strip():
            return _rpc_error(req_id, -32602, "Invalid params: tools/call requires a non-empty string 'name'")
        raw_args = params.get("arguments")
        if raw_args is not None and not isinstance(raw_args, dict):
            return _rpc_error(req_id, -32602, "Invalid params: tools/call 'arguments' must be an object")
        arguments = raw_args or {}

        if tool_name in ("propose_vendor_payout", "simulate_vendor_payout"):
            try:
                eval_res = guard.simulate(arguments) if tool_name == "simulate_vendor_payout" else guard.evaluate(arguments)
            except ValueError as exc:
                err_payload = {"error": str(exc)}
                return _rpc_result(
                    req_id,
                    {
                        "isError": True,
                        "structuredContent": err_payload,
                        "content": [{"type": "text", "text": json.dumps(err_payload, indent=2)}],
                    },
                )
            is_error = eval_res.decision == "BLOCK"
            payload = eval_res.to_dict()
            if tool_name == "simulate_vendor_payout":
                payload["dry_run"] = True
            return _rpc_result(
                req_id,
                {
                    "isError": is_error,
                    "structuredContent": payload,
                    "content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
                },
            )

        if tool_name == "list_pending_approvals":
            pending = guard.pending_approvals
            return _rpc_result(
                req_id,
                {
                    "isError": False,
                    "structuredContent": {"pending": pending},
                    "content": [{"type": "text", "text": json.dumps(pending, indent=2)}],
                },
            )

        if tool_name == "verify_audit_chain":
            check = guard.ledger.verify_chain().to_dict()
            return _rpc_result(
                req_id,
                {
                    "isError": not check["valid"],
                    "structuredContent": check,
                    "content": [{"type": "text", "text": json.dumps(check, indent=2)}],
                },
            )

        if tool_name == "resolve_dual_approval":
            try:
                res = guard.approve_pending(
                    tx_id=_coerce_scalar_text(arguments, "tx_id"),
                    approver_id=_coerce_scalar_text(arguments, "approver_id"),
                    action=_coerce_scalar_text(arguments, "action", "APPROVE"),
                )
            except (PermissionError, KeyError, ValueError) as exc:
                err_payload = {"error": str(exc)}
                return _rpc_result(
                    req_id,
                    {
                        "isError": True,
                        "structuredContent": err_payload,
                        "content": [{"type": "text", "text": json.dumps(err_payload, indent=2)}],
                    },
                )
            return _rpc_result(
                req_id,
                {
                    "isError": False,
                    "structuredContent": res,
                    "content": [{"type": "text", "text": json.dumps(res, indent=2)}],
                },
            )

        if tool_name == "get_audit_summary":
            summary = guard.summary()
            return _rpc_result(
                req_id,
                {
                    "isError": not summary["chain_valid"],
                    "structuredContent": summary,
                    "content": [{"type": "text", "text": json.dumps(summary, indent=2)}],
                },
            )

        return _rpc_error(req_id, -32601, f"Unknown tool: {tool_name!r}")

    return _rpc_error(req_id, -32601, f"Method not found: {method!r}")


def serve_stdio(guard: TreasuryGuard | None = None) -> None:
    """Run line-delimited MCP JSON-RPC 2.0 server on stdin/stdout."""
    active_guard = guard or TreasuryGuard()
    for line in sys.stdin:
        raw = line.strip()
        if not raw:
            continue
        try:
            msg = json.loads(raw)
        except json.JSONDecodeError as exc:
            resp = _rpc_error(None, -32700, f"Parse error: {exc}")
        else:
            if not isinstance(msg, dict):
                resp = _rpc_error(None, -32600, "Request must be a JSON object")
            else:
                resp = handle_mcp_request(active_guard, msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    serve_stdio()
