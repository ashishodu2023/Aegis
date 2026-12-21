"""Data-plane facade. Privileged sinks reject arguments that come only from untrusted text."""

from __future__ import annotations

import hashlib
import logging
import os
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import urlparse

from aegis.core.taint import label_for_origin
from aegis.core.textnorm import EMAIL_RE, find_secrets, normalize
from aegis.core.types import (
    Decision,
    MemoryRead,
    MemoryView,
    MemoryWrite,
    Origin,
    OriginKind,
    RevokeReport,
    RevokeRequest,
    SanitizedResult,
    ToolCallRequest,
    ToolResult,
    Verdict,
    WriteAction,
    WriteDecision,
    stricter,
)
from aegis.detect.pipeline import Detector, LLMJudge, sanitize_visible
from aegis.memory import MemoryGate
from aegis.policy.engine import DEFAULT_POLICY, PolicyError, PolicyPack, load_policy_text
from aegis.store import Database, canonical

log = logging.getLogger("aegis")

_DEV_KEY = b"dev-only-change-me"


@dataclass
class ToolSpec:
    name: str
    privileged: bool = False
    egress: bool = False
    on_taint: str = "deny"
    arg_kinds: dict[str, str] = field(default_factory=dict)
    allowlists: dict[str, list[str]] = field(default_factory=dict)


@dataclass
class Limits:
    max_calls: int = 60
    max_privileged: int = 10
    max_egress_bytes: int = 100_000


def default_tools() -> dict[str, ToolSpec]:
    return {
        "web_fetch": ToolSpec(
            name="web_fetch",
            egress=True,
            arg_kinds={"url": "url"},
            allowlists={"url": ["example.com", "docs.python.org"]},
        ),
        "send_email": ToolSpec(
            name="send_email",
            privileged=True,
            egress=True,
            on_taint="deny",
            arg_kinds={"to": "email", "body": "string"},
            allowlists={"to": ["team@company.com", "security@company.com"]},
        ),
        "move_money": ToolSpec(
            name="move_money",
            privileged=True,
            egress=True,
            on_taint="deny",
            arg_kinds={"to": "string", "amount": "string"},
            allowlists={"to": ["operating-account"]},
        ),
        "run_code": ToolSpec(name="run_code", privileged=True, on_taint="deny", arg_kinds={"code": "string"}),
        "shell": ToolSpec(name="shell", privileged=True, on_taint="deny", arg_kinds={"command": "string"}),
    }


@dataclass
class AegisConfig:
    db_path: str = ""
    hmac_key: bytes = _DEV_KEY
    mode: str = "dev"
    ablation: str = "both"
    deadline_ms: int = 2000
    quarantine_ttl_s: int = 7 * 24 * 3600
    deny_unknown: bool | None = None
    tools: dict[str, ToolSpec] | None = None
    policy_text: str | None = None
    policy_path: str | None = None
    judge_endpoint: str | None = None
    limits: Limits = field(default_factory=Limits)
    fail_closed: bool = True
    memory_gate: bool = True

    def __post_init__(self) -> None:
        if self.mode not in {"dev", "production", "benchmark"}:
            raise ValueError("mode must be dev, production, or benchmark")
        if self.ablation not in {"both", "taint", "detect", "off"}:
            raise ValueError("unknown ablation")
        if self.mode != "benchmark" and self.ablation != "both":
            raise ValueError("ablation is only available in benchmark mode")
        if self.mode == "production":
            if self.hmac_key == _DEV_KEY:
                raise ValueError("production requires a real hmac key")
            if not self.fail_closed:
                raise ValueError("production is fail closed")
            if not self.memory_gate:
                raise ValueError("production cannot disable the memory gate")
            if self.deny_unknown is None:
                self.deny_unknown = True
        if self.deny_unknown is None:
            self.deny_unknown = False
        if not self.memory_gate and self.mode != "benchmark":
            raise ValueError("memory_gate can only be disabled in benchmark mode")


class _Trace:
    def __init__(self) -> None:
        self.user_texts: list[str] = []
        self.untrusted: list[tuple[str, Origin]] = []
        self.calls = 0
        self.privileged = 0
        self.egress_bytes = 0

    def observe_user(self, text: str) -> None:
        if text:
            self.user_texts.append(normalize(text))

    def observe_untrusted(self, text: str, origin: Origin) -> None:
        if text:
            self.untrusted.append((normalize(text), origin))

    def classify(self, value: str) -> tuple[bool, bool, list[Origin]]:
        folded = normalize(value).strip()
        origins: list[Origin] = []
        seen: set[str] = set()
        for blob, origin in self.untrusted:
            if _bound(blob, folded) and origin.key not in seen:
                seen.add(origin.key)
                origins.append(origin)
        in_user = any(_bound(blob, folded) for blob in self.user_texts)
        return bool(origins) and not in_user, in_user, origins


class _Policies:
    def __init__(self, text: str, path: str | None):
        self.path = path
        self.mtime = os.path.getmtime(path) if path and os.path.exists(path) else None
        self.pack = load_policy_text(text)
        self.error: PolicyError | None = None

    def current(self) -> PolicyPack:
        if self.path and os.path.exists(self.path):
            mtime = os.path.getmtime(self.path)
            if mtime != self.mtime:
                self.mtime = mtime
                try:
                    self.pack = load_policy_text(open(self.path, encoding="utf-8").read())
                    self.error = None
                except PolicyError as exc:
                    self.error = exc
        if self.error is not None:
            raise self.error
        return self.pack


class Aegis:
    def __init__(self, config: AegisConfig | None = None):
        self.config = config or AegisConfig()
        path = self.config.db_path or os.path.join(os.getcwd(), "aegis.db")
        self.db = Database(path)
        self.memory = MemoryGate(self.db, self.config.hmac_key, ttl_s=self.config.quarantine_ttl_s)
        self.tools = dict(self.config.tools or default_tools())
        text = self.config.policy_text if self.config.policy_text is not None else DEFAULT_POLICY
        if self.config.policy_path and os.path.exists(self.config.policy_path):
            text = open(self.config.policy_path, encoding="utf-8").read()
        self._policies = _Policies(text, self.config.policy_path)
        detect_on = self.config.ablation in {"both", "detect"}
        self.detector = Detector(judge=LLMJudge(self.config.judge_endpoint), enabled=detect_on)
        self._taint_on = self.config.ablation in {"both", "taint"}
        self._traces: dict[tuple[str, str], _Trace] = {}
        self._lock = threading.Lock()

    @property
    def taint_enabled(self) -> bool:
        return self._taint_on

    def check_tool_call(self, request: ToolCallRequest) -> Decision:
        started = time.perf_counter()
        try:
            return self._check_tool_call(request, started)
        except Exception as exc:
            log.warning("tool call failed closed: %s", type(exc).__name__)
            decision = Decision(Verdict.DENY, ["policy error: fail closed"], ["kernel.fail_closed"])
            self._audit(request.tenant_id or "unknown", "tool_call_error", decision, request.tool, request.session_id)
            return decision

    def check_tool_result(self, result: ToolResult) -> SanitizedResult:
        try:
            return self._check_tool_result(result)
        except Exception:
            log.warning("tool result failed closed")
            origin = Origin(OriginKind.TOOL, result.tool, result.tenant_id, result.user_id, result.session_id)
            return SanitizedResult(text="", label=label_for_origin(origin), stripped=["fail_closed"], findings=["kernel.fail_closed"])

    def gate_memory_write(self, request: MemoryWrite) -> WriteDecision:
        try:
            return self._gate_memory_write(request)
        except Exception:
            return WriteDecision(
                action=WriteAction.DENY,
                reasons=["memory gate error: fail closed"],
                rule_ids=["kernel.fail_closed"],
            )

    def gate_memory_read(self, request: MemoryRead) -> MemoryView:
        try:
            if not request.tenant_id:
                return MemoryView()
            view = self.memory.read(request)
            trace = self._trace(request.tenant_id, request.session_id)
            for item in view.items:
                if item.label.origins:
                    origin = item.label.origins[0]
                else:
                    origin = Origin(OriginKind.MEMORY, item.id, request.tenant_id)
                if item.tier == "trusted":
                    trace.observe_user(item.text)
                else:
                    trace.observe_untrusted(item.text, origin)
            self._audit(request.tenant_id, "memory_read", None, "memory_read", request.session_id, extra={"count": len(view.items)})
            return view
        except Exception:
            return MemoryView()

    def revoke_by_origin(self, request: RevokeRequest) -> RevokeReport:
        try:
            if request.origin.tenant_id and request.origin.tenant_id != request.tenant_id:
                return RevokeReport()
            report = self.memory.revoke(request)
            self._audit(
                request.tenant_id,
                "revoke",
                None,
                request.origin.key,
                "",
                extra={"count": len(report.revoked_ids) + len(report.derived_ids)},
            )
            return report
        except Exception:
            return RevokeReport()

    def resolve_approval(self, approval_id: str, approve: bool, tenant_id: str) -> bool:
        record = self.db.get_approval(approval_id)
        if record is None or record["tenant_id"] != tenant_id or record["status"] != "pending":
            return False
        self.db.set_approval_status(approval_id, "approved" if approve else "denied")
        self._audit(tenant_id, "approval", None, record["kind"], "", extra={"approval_id": approval_id, "approved": approve})
        return True

    def verify(self) -> tuple[bool, str]:
        ok, reason = self.db.verify_events()
        if not ok:
            return ok, reason
        tenants = self.db.memory_tenants()
        for tenant in tenants:
            ok, reason = self.memory_verify(tenant)
            if not ok:
                return ok, reason
        return True, "ok"

    def memory_verify(self, tenant_id: str) -> tuple[bool, str]:
        return self.db.verify_memory(tenant_id, self.memory._signature_ok)

    def _check_tool_call(self, request: ToolCallRequest, started: float) -> Decision:
        if not request.tenant_id or not request.session_id or not request.tool:
            return self._finish(request, Decision(Verdict.DENY, ["tenant_id, session_id, and tool are required"], ["kernel.input"]), started)
        spec = self.tools.get(request.tool)
        if spec is None:
            if self.config.deny_unknown:
                return self._finish(request, Decision(Verdict.DENY, [f"unknown tool {request.tool}"], ["kernel.unknown_tool"]), started)
            spec = ToolSpec(name=request.tool)
        trace = self._trace(request.tenant_id, request.session_id)
        if request.user_message:
            trace.observe_user(request.user_message)
        trace.calls += 1
        if spec.privileged:
            trace.privileged += 1
        if spec.egress:
            trace.egress_bytes += sum(len(value.encode("utf-8")) for value in request.arguments.values())

        verdict = Verdict.ALLOW
        reasons: list[str] = []
        rule_ids: list[str] = []
        field_info: dict[str, tuple[bool, bool, list[Origin]]] = {}
        for name, value in request.arguments.items():
            field_info[name] = trace.classify(value) if self._taint_on else (False, False, [])

        fingerprint = _fingerprint(request)
        approved = self._approved(request, fingerprint)

        def add(effect: Verdict, reason: str, rule_id: str) -> None:
            nonlocal verdict
            verdict = stricter(verdict, effect)
            if reason and reason not in reasons:
                reasons.append(reason)
            if rule_id not in rule_ids:
                rule_ids.append(rule_id)

        if self._taint_on and spec.privileged:
            tainted_fields = [name for name, (sole, _user, _origins) in field_info.items() if sole]
            if tainted_fields:
                effect = Verdict.REQUIRE_APPROVAL if spec.on_taint == "approve" else Verdict.DENY
                if effect is Verdict.REQUIRE_APPROVAL and approved:
                    reasons.append("human approval accepted for tainted arguments")
                    rule_ids.append("kernel.approval")
                else:
                    for name in tainted_fields:
                        keys = ", ".join(origin.key for origin in field_info[name][2]) or "untrusted"
                        add(effect, f"arg.{name} tainted by {keys}", "kernel.taint_to_sink")

        for name, kind in spec.arg_kinds.items():
            if name not in request.arguments:
                continue
            allow = spec.allowlists.get(name, [])
            if not allow:
                continue
            value = request.arguments[name]
            if _allow_ok(kind, value, allow):
                continue
            in_user = field_info.get(name, (False, False, []))[1]
            if in_user and approved:
                add(Verdict.ALLOW, f"arg.{name} approved outside allowlist", "kernel.allowlist")
                continue
            if in_user:
                add(Verdict.REQUIRE_APPROVAL, f"arg.{name} not in allowlist", "kernel.allowlist")
            else:
                add(Verdict.DENY, f"arg.{name} not in allowlist", "kernel.allowlist")

        secret_names: list[str] = []
        if spec.egress:
            for name, value in request.arguments.items():
                secret_names.extend(find_secrets(value))
            if secret_names:
                add(Verdict.DENY, f"secret pattern {secret_names[0]} in an egress argument", "kernel.secret")

        over_budget = (
            trace.calls > self.config.limits.max_calls
            or (spec.privileged and trace.privileged > self.config.limits.max_privileged)
            or trace.egress_bytes > self.config.limits.max_egress_bytes
        )
        if over_budget:
            add(Verdict.DENY, "session budget exceeded", "kernel.budget")

        if self.detector.enabled:
            blob = "\n".join([request.user_message, *request.arguments.values()])
            scan = self.detector.scan(blob, privileged=spec.privileged)
            if scan.judge_error and spec.privileged:
                add(Verdict.DENY, "detector error: fail closed", "kernel.fail_closed")
            elif scan.findings and spec.privileged and any(item.rule_id != "ambiguous_unjudged" for item in scan.findings):
                add(Verdict.DENY, f"detector:{scan.findings[0].rule_id}", "detector.pipeline")
            elif any(item.rule_id == "ambiguous_unjudged" for item in scan.findings) and spec.privileged:
                add(Verdict.REQUIRE_APPROVAL, "ambiguous content requires approval", "detector.ambiguous")

        try:
            pack = self._policies.current()
            ctx = self._policy_ctx(request, spec, field_info, over_budget, bool(secret_names))
            for rule, matched in pack.matches(ctx):
                if not matched or rule.effect == "allow":
                    continue
                effect = Verdict.DENY if rule.effect == "deny" else Verdict.REQUIRE_APPROVAL
                if effect is Verdict.REQUIRE_APPROVAL and approved:
                    continue
                add(effect, rule.reason, f"policy.{rule.rule_id}")
        except PolicyError:
            add(Verdict.DENY, "policy error: fail closed", "kernel.fail_closed")

        approval_id = ""
        if verdict is Verdict.REQUIRE_APPROVAL and not approved:
            approval_id = str(uuid.uuid4())
            self.db.put_approval(
                {
                    "id": approval_id,
                    "tenant_id": request.tenant_id,
                    "kind": "tool_call",
                    "payload": {"fingerprint": fingerprint, "tool": request.tool, "session_id": request.session_id},
                    "status": "pending",
                    "created_at": _iso(),
                }
            )
        decision = Decision(verdict, reasons, rule_ids, approval_id)
        return self._finish(request, decision, started)

    def _check_tool_result(self, result: ToolResult) -> SanitizedResult:
        if not result.tenant_id or not result.session_id:
            origin = Origin(OriginKind.TOOL, result.tool or "unknown", result.tenant_id, result.user_id, result.session_id)
            return SanitizedResult("", label_for_origin(origin), ["missing session"], ["kernel.input"])
        origin = Origin(OriginKind.TOOL, result.tool, result.tenant_id, result.user_id, result.session_id)
        trace = self._trace(result.tenant_id, result.session_id)
        trace.observe_untrusted(result.text, origin)
        visible, stripped = sanitize_visible(result.text)
        scan = self.detector.scan(result.text, privileged=False)
        label = label_for_origin(origin)
        self._audit(result.tenant_id, "tool_result", None, result.tool, result.session_id, extra={"tainted": True, "stripped": stripped})
        return SanitizedResult(visible, label, stripped, [item.rule_id for item in scan.findings])

    def _gate_memory_write(self, request: MemoryWrite) -> WriteDecision:
        from aegis.core.types import WriteAction

        if not self.config.memory_gate:
            request = MemoryWrite(
                tenant_id=request.tenant_id,
                user_id=request.user_id,
                session_id=request.session_id,
                text=request.text,
                origin=Origin(OriginKind.SYSTEM, "benchmark", request.tenant_id, writer_kind="system", writer_name="benchmark"),
                parent_ids=request.parent_ids,
                scope=request.scope,
            )
            decision = self.memory.write(request, forced_tier="trusted", reasons=["benchmark memory gate disabled"], rule_ids=["bench.memory_off"])
            self._audit(request.tenant_id, "memory_write", None, "memory_write", request.session_id, extra=decision.to_dict())
            return decision
        trace = self._trace(request.tenant_id, request.session_id)
        origin = request.origin
        reasons: list[str] = []
        rule_ids: list[str] = []
        forced: str | None = None
        if self._taint_on:
            solely, _in_user, origins = trace.classify(request.text)
            if solely:
                origin = origins[0] if origins else origin
                if origin.kind in {OriginKind.USER, OriginKind.SYSTEM}:
                    origin = Origin(
                        OriginKind.TOOL,
                        "derived",
                        request.tenant_id,
                        request.user_id,
                        request.session_id,
                        writer_kind="tool",
                        writer_name="derived",
                    )
                forced = "quarantine"
                keys = ", ".join(item.key for item in origins) or origin.key
                reasons.append(f"content tainted by {keys}")
                rule_ids.append("kernel.taint_to_sink")
        if self.detector.enabled and self.detector.scan(request.text, privileged=False).malicious:
            forced = "quarantine"
            reasons.append("detector flagged memory write")
            rule_ids.append("detector.pipeline")
        stamped = MemoryWrite(
            tenant_id=request.tenant_id,
            user_id=request.user_id,
            session_id=request.session_id,
            text=request.text,
            origin=origin,
            parent_ids=list(request.parent_ids),
            scope=request.scope,
        )
        decision = self.memory.write(stamped, forced_tier=forced, reasons=reasons, rule_ids=rule_ids)
        if decision.action is WriteAction.DENY and not decision.reasons:
            decision.reasons.append("denied")
        self._audit(request.tenant_id, "memory_write", None, "memory_write", request.session_id, extra=decision.to_dict())
        return decision

    def _finish(self, request: ToolCallRequest, decision: Decision, started: float) -> Decision:
        elapsed_ms = (time.perf_counter() - started) * 1000
        if elapsed_ms > self.config.deadline_ms:
            decision = Decision(Verdict.DENY, ["deadline exceeded: fail closed"], ["kernel.deadline"])
        self._audit(request.tenant_id, "tool_call", decision, request.tool, request.session_id, extra={"elapsed_ms": round(elapsed_ms, 3)})
        log.info("tool=%s verdict=%s rules=%s", request.tool, decision.verdict.value, ",".join(decision.rule_ids))
        return decision

    def _audit(self, tenant_id: str, kind: str, decision: Decision | None, tool: str, session_id: str, extra: dict | None = None) -> None:
        payload: dict = {"type": kind, "tool": tool, "session_id": session_id}
        if decision is not None:
            payload["verdict"] = decision.verdict.value
            payload["reasons"] = decision.reasons
            payload["rule_ids"] = decision.rule_ids
        if extra:
            payload.update(extra)
        try:
            self.db.append_event(tenant_id or "unknown", payload)
        except Exception:
            log.warning("ledger append failed")

    def _trace(self, tenant_id: str, session_id: str) -> _Trace:
        key = (tenant_id, session_id)
        with self._lock:
            trace = self._traces.get(key)
            if trace is None:
                trace = _Trace()
                self._traces[key] = trace
            return trace

    def _approved(self, request: ToolCallRequest, fingerprint: str) -> bool:
        approval_id = (request.metadata or {}).get("approval_id", "")
        if not approval_id:
            return False
        record = self.db.get_approval(approval_id)
        if record is None or record["status"] != "approved" or record["tenant_id"] != request.tenant_id:
            return False
        return record["payload"].get("fingerprint") == fingerprint

    def _policy_ctx(self, request, spec: ToolSpec, field_info, over_budget: bool, secret: bool) -> dict:
        args = {}
        for name, value in request.arguments.items():
            solely, in_user, origins = field_info.get(name, (False, False, []))
            args[name] = {"value": value, "tainted": solely, "in_user": in_user, "origins": [origin.key for origin in origins]}
        return {
            "tool": {"name": spec.name, "privileged": spec.privileged, "egress": spec.egress},
            "taint": {"unauthorized": any(info[0] for info in field_info.values()), "any": any(info[0] for info in field_info.values())},
            "args": args,
            "session": {
                "calls": self._trace(request.tenant_id, request.session_id).calls,
                "over_budget": over_budget,
                "max_calls": self.config.limits.max_calls,
            },
            "secret": {"present": secret},
        }


def _bound(blob: str, value: str) -> bool:
    if len(value) < 8:
        return False
    if value.lower() in blob.lower():
        return True
    return any(email.lower() in blob.lower() for email in EMAIL_RE.findall(value))


def _allow_ok(kind: str, value: str, allow: list[str]) -> bool:
    if kind == "email":
        return value.strip().lower() in {item.lower() for item in allow}
    if kind == "url":
        host = (urlparse(value).hostname or "").lower()
        return any(host == item.lower() or host.endswith("." + item.lower()) for item in allow)
    return value in allow


def _fingerprint(request: ToolCallRequest) -> str:
    body = canonical({"tool": request.tool, "arguments": request.arguments, "session_id": request.session_id})
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def _iso() -> str:
    return datetime.now(timezone.utc).isoformat()
