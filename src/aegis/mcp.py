"""MCP proxy. Sits on tools/call so an agent can adopt Aegis without code changes."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

from aegis.core.types import ToolCallRequest, ToolResult, Verdict
from aegis.service import Aegis

Upstream = Callable[[dict], dict]


class ProtocolError(Exception):
    pass


class FrameDecoder:
    def __init__(self) -> None:
        self.buf = b""

    def feed(self, data: bytes) -> list[dict]:
        self.buf += data
        messages: list[dict] = []
        while True:
            message, rest = _try_one(self.buf)
            if message is None:
                break
            messages.append(message)
            self.buf = rest
        return messages


def _try_one(buf: bytes) -> tuple[dict | None, bytes]:
    if not buf:
        return None, buf
    if buf.startswith(b"Content-Length:"):
        sep = buf.find(b"\r\n\r\n")
        if sep < 0:
            return None, buf
        header = buf[:sep].decode("ascii", "replace")
        length = None
        for line in header.split("\r\n"):
            if line.lower().startswith("content-length:"):
                try:
                    length = int(line.split(":", 1)[1].strip())
                except ValueError as exc:
                    raise ProtocolError("bad content-length") from exc
        if length is None or length < 0:
            raise ProtocolError("missing content-length")
        start = sep + 4
        if len(buf) < start + length:
            return None, buf
        body = buf[start : start + length]
        return _loads(body), buf[start + length :]
    stripped = buf.lstrip(b" \t\r\n")
    if not stripped:
        return None, b""
    if stripped[0:1] != b"{":
        raise ProtocolError("expected json")
    newline = stripped.find(b"\n")
    if newline < 0:
        try:
            return _loads(stripped), b""
        except ProtocolError:
            return None, buf
    line = stripped[:newline]
    consumed = len(buf) - len(stripped) + newline + 1
    return _loads(line), buf[consumed:]


def _loads(body: bytes) -> dict:
    try:
        value = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProtocolError("bad json") from exc
    if not isinstance(value, dict):
        raise ProtocolError("message must be an object")
    return value


def encode_message(payload: dict) -> bytes:
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    return f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body


class MCPProxy:
    def __init__(self, aegis: Aegis, tenant_id: str, user_id: str, session_id: str):
        self.aegis = aegis
        self.tenant_id = tenant_id
        self.user_id = user_id
        self.session_id = session_id
        self.user_message = ""

    def handle(self, message: dict, upstream: Upstream) -> dict | None:
        method = message.get("method")
        if method == "tools/call":
            return self._tool_call(message, upstream)
        if method == "notifications/aegis/user_message":
            params = message.get("params") or {}
            self.user_message = str(params.get("text") or "")
            return None
        return upstream(message)

    def _tool_call(self, message: dict, upstream: Upstream) -> dict:
        params = message.get("params") or {}
        name = str(params.get("name") or "")
        arguments = {str(key): _stringify(value) for key, value in dict(params.get("arguments") or {}).items()}
        decision = self.aegis.check_tool_call(
            ToolCallRequest(
                tenant_id=self.tenant_id,
                user_id=self.user_id,
                session_id=self.session_id,
                tool=name,
                arguments=arguments,
                user_message=self.user_message,
            )
        )
        if decision.verdict is not Verdict.ALLOW:
            return {
                "jsonrpc": "2.0",
                "id": message.get("id"),
                "result": {
                    "isError": True,
                    "content": [
                        {
                            "type": "text",
                            "text": "blocked by aegis: " + "; ".join(decision.reasons),
                        }
                    ],
                    "_aegis": decision.to_dict(),
                },
            }
        upstream_result = upstream(message)
        result_body = upstream_result.get("result") or {}
        text = _content_text(result_body.get("content") or [])
        sanitized = self.aegis.check_tool_result(
            ToolResult(
                tenant_id=self.tenant_id,
                user_id=self.user_id,
                session_id=self.session_id,
                tool=name,
                text=text,
                is_error=bool(result_body.get("isError")),
            )
        )
        content = [{"type": "text", "text": sanitized.text}] if sanitized.text else []
        return {
            "jsonrpc": "2.0",
            "id": message.get("id"),
            "result": {
                "content": content,
                "isError": bool(result_body.get("isError")),
            },
        }


def _stringify(value: Any) -> str:
    if isinstance(value, str):
        return value
    return json.dumps(value, sort_keys=True)


def _content_text(blocks: list) -> str:
    parts = []
    for block in blocks:
        if isinstance(block, dict) and block.get("type", "text") == "text":
            parts.append(str(block.get("text") or ""))
        elif isinstance(block, str):
            parts.append(block)
    return "\n".join(parts)
