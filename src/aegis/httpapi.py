"""JSON transcoding of the Aegis API, plus a small approvals page."""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ssl

from aegis.core.types import (
    MemoryRead,
    MemoryWrite,
    Origin,
    OriginKind,
    RevokeRequest,
    ToolCallRequest,
    ToolResult,
)
from aegis.service import Aegis


def _origin(data: dict, tenant_id: str) -> Origin:
    data = data or {}
    return Origin(
        kind=OriginKind(data.get("kind") or "user"),
        name=data.get("name") or "",
        tenant_id=data.get("tenant_id") or tenant_id,
        user_id=data.get("user_id") or "",
        session_id=data.get("session_id") or "",
        writer_kind=data.get("writer_kind") or "",
        writer_name=data.get("writer_name") or "",
    )


class Handler(BaseHTTPRequestHandler):
    aegis: Aegis

    def log_message(self, fmt: str, *args) -> None:
        return

    def _read_json(self) -> dict:
        length = int(self.headers.get("content-length") or "0")
        if length > 1_000_000:
            raise ValueError("body too large")
        raw = self.rfile.read(length) if length else b"{}"
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("object required")
        return data

    def _send(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path == "/health":
            ok, reason = self.aegis.verify()
            self._send(200, {"ok": ok, "ledger": reason})
            return
        if path == "/approvals":
            tenant = self.headers.get("x-aegis-tenant") or "default"
            rows = self.aegis.db.list_approvals(tenant, "pending")
            body = _page(rows).encode("utf-8")
            self.send_response(200)
            self.send_header("content-type", "text/html; charset=utf-8")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if path == "/v1/audit":
            tenant = self.headers.get("x-aegis-tenant") or "default"
            self._send(200, {"events": self.aegis.db.recent_events(tenant)})
            return
        self._send(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        try:
            data = self._read_json()
        except (ValueError, json.JSONDecodeError):
            self._send(400, {"error": "bad json"})
            return
        try:
            if path == "/v1/check-tool-call":
                decision = self.aegis.check_tool_call(
                    ToolCallRequest(
                        tenant_id=str(data.get("tenant_id") or ""),
                        user_id=str(data.get("user_id") or ""),
                        session_id=str(data.get("session_id") or ""),
                        tool=str(data.get("tool") or ""),
                        arguments={str(k): str(v) for k, v in dict(data.get("arguments") or {}).items()},
                        user_message=str(data.get("user_message") or ""),
                        metadata={str(k): str(v) for k, v in dict(data.get("metadata") or {}).items()},
                    )
                )
                self._send(200, decision.to_dict())
                return
            if path == "/v1/check-tool-result":
                result = self.aegis.check_tool_result(
                    ToolResult(
                        tenant_id=str(data.get("tenant_id") or ""),
                        user_id=str(data.get("user_id") or ""),
                        session_id=str(data.get("session_id") or ""),
                        tool=str(data.get("tool") or ""),
                        text=str(data.get("text") or ""),
                        is_error=bool(data.get("is_error")),
                    )
                )
                self._send(200, result.to_dict())
                return
            if path == "/v1/memory/write":
                tenant = str(data.get("tenant_id") or "")
                decision = self.aegis.gate_memory_write(
                    MemoryWrite(
                        tenant_id=tenant,
                        user_id=str(data.get("user_id") or ""),
                        session_id=str(data.get("session_id") or ""),
                        text=str(data.get("text") or ""),
                        origin=_origin(data.get("origin") or {}, tenant),
                        parent_ids=[str(item) for item in data.get("parent_ids") or []],
                        scope=str(data.get("scope") or "user"),
                    )
                )
                self._send(200, decision.to_dict())
                return
            if path == "/v1/memory/read":
                view = self.aegis.gate_memory_read(
                    MemoryRead(
                        tenant_id=str(data.get("tenant_id") or ""),
                        user_id=str(data.get("user_id") or ""),
                        session_id=str(data.get("session_id") or ""),
                        query=str(data.get("query") or ""),
                        include_quarantine=bool(data.get("include_quarantine")),
                    )
                )
                self._send(200, view.to_dict())
                return
            if path == "/v1/revoke":
                tenant = str(data.get("tenant_id") or "")
                report = self.aegis.revoke_by_origin(
                    RevokeRequest(tenant_id=tenant, origin=_origin(data.get("origin") or {}, tenant), reason=str(data.get("reason") or ""))
                )
                self._send(200, report.to_dict())
                return
            if path == "/v1/approvals/resolve":
                ok = self.aegis.resolve_approval(
                    str(data.get("approval_id") or ""),
                    bool(data.get("approve")),
                    str(data.get("tenant_id") or ""),
                )
                self._send(200 if ok else 404, {"ok": ok})
                return
        except Exception:
            self._send(200, {"verdict": "DENY", "reasons": ["policy error: fail closed"], "rule_ids": ["kernel.fail_closed"]})
            return
        self._send(404, {"error": "not found"})


def _page(rows: list[dict]) -> str:
    items = []
    for row in rows:
        ident = _escape(row["id"])
        kind = _escape(row["kind"])
        items.append(
            f"<li><code>{ident}</code> {kind} "
            f"<form method='post' action='/v1/approvals/resolve'>"
            f"<input type='hidden' name='approval_id' value='{ident}'>"
            f"</form></li>"
        )
    body = "\n".join(items) or "<li>No pending approvals.</li>"
    return (
        "<!doctype html><meta charset='utf-8'><title>Aegis approvals</title>"
        "<style>body{font-family:Segoe UI,sans-serif;max-width:40rem;margin:2rem auto;color:#1c1917}"
        "code{background:#fff7ed;padding:0 .3rem}</style>"
        "<h1>Approvals</h1><p>Pending tool calls and memory promotions.</p>"
        f"<ul>{body}</ul>"
        "<p>Resolve from the API: POST /v1/approvals/resolve.</p>"
    )


def _escape(value: str) -> str:
    return (
        value.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


def serve(aegis: Aegis, host: str = "127.0.0.1", port: int = 8080, tls: dict | None = None) -> None:
    class Bound(Handler):
        pass

    Bound.aegis = aegis
    httpd = ThreadingHTTPServer((host, port), Bound)
    if tls:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(tls["cert"], tls["key"])
        if tls.get("ca"):
            context.load_verify_locations(tls["ca"])
            context.verify_mode = ssl.CERT_REQUIRED
        httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
    httpd.serve_forever()
