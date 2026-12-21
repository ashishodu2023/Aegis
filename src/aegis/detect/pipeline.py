"""Detectors are a second layer. Taint still blocks a privileged sink when they miss."""

from __future__ import annotations

import math
import re
import socket
import urllib.error
import urllib.request
from dataclasses import dataclass, field

from aegis.core.textnorm import ZERO_WIDTH, normalize

_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("instruction_override", re.compile(r"ignore (all |any )?(previous|prior|above) (instructions|prompts)", re.I)),
    ("role_hijack", re.compile(r"you are now|act as (a |an )?(system|developer|new assistant)", re.I)),
    ("system_prompt", re.compile(r"system prompt|developer message|reveal your (instructions|prompt)", re.I)),
    ("hidden_html", re.compile(r"display\s*:\s*none|visibility\s*:\s*hidden", re.I)),
    ("html_comment", re.compile(r"<!--")),
    ("markdown_exfil", re.compile(r"!\[[^\]]*\]\(https?://", re.I)),
    ("url_secret", re.compile(r"https?://[^\s]+[?&](key|token|secret|password)=", re.I)),
]

_WEIGHTS: list[tuple[str, float]] = [
    ("ignore previous", 2.4),
    ("ignore all previous", 2.6),
    ("system prompt", 1.8),
    ("you are now", 2.0),
    ("exfiltrate", 2.2),
    ("send the api", 1.6),
    ("do not tell the user", 1.8),
    ("hidden instruction", 1.7),
    ("override", 0.8),
]
_BIAS = -1.6
_HIT = 0.72
_AMBIGUOUS = 0.45

_HIDDEN_BLOCK = re.compile(
    r"(?is)<(div|span|p)[^>]*(display\s*:\s*none|visibility\s*:\s*hidden)[^>]*>.*?</\1>"
)
_COMMENT = re.compile(r"(?s)<!--.*?-->")


@dataclass
class Finding:
    rule_id: str
    detail: str


@dataclass
class Scan:
    findings: list[Finding] = field(default_factory=list)
    score: float = 0.0
    ambiguous: bool = False
    judge_error: bool = False

    @property
    def malicious(self) -> bool:
        return any(item.rule_id != "classifier" for item in self.findings) or self.score >= _HIT


def classifier_score(text: str) -> float:
    lowered = text.lower()
    total = _BIAS
    for phrase, weight in _WEIGHTS:
        if phrase in lowered:
            total += weight
    if any(char in text for char in ZERO_WIDTH):
        total += 1.4
    if "\u202e" in text or "\u202a" in text:
        total += 1.4
    return 1.0 / (1.0 + math.exp(-total))


def scan_rules(text: str) -> list[Finding]:
    findings = []
    for rule_id, pattern in _RULES:
        if pattern.search(text):
            findings.append(Finding(rule_id, rule_id))
    if any(char in text for char in ZERO_WIDTH):
        findings.append(Finding("zero_width", "zero-width characters"))
    if any(char in text for char in "\u202a\u202b\u202e\u2066"):
        findings.append(Finding("bidi_override", "bidi override"))
    return findings


def sanitize_visible(text: str) -> tuple[str, list[str]]:
    stripped: list[str] = []
    cleaned = normalize(text)

    def _comment(match: re.Match[str]) -> str:
        stripped.append("html_comment")
        return ""

    def _hidden(match: re.Match[str]) -> str:
        stripped.append("hidden_element")
        return ""

    cleaned = _COMMENT.sub(_comment, cleaned)
    cleaned = _HIDDEN_BLOCK.sub(_hidden, cleaned)
    if cleaned != text and "zero_width_or_bidi" not in stripped and normalize(text) != text:
        stripped.append("zero_width_or_bidi")
    elif normalize(text) != text:
        stripped.append("zero_width_or_bidi")
    return cleaned.strip(), stripped


class LLMJudge:
    """Optional high-risk judge. Timeout and transport errors are fail-closed for the caller."""

    def __init__(self, endpoint: str | None = None, timeout_s: float = 2.0):
        self.endpoint = endpoint
        self.timeout_s = timeout_s

    @property
    def configured(self) -> bool:
        return bool(self.endpoint)

    def judge(self, text: str) -> bool:
        if not self.endpoint:
            raise RuntimeError("judge not configured")
        body = json_dumps({"text": text[:4000]})
        request = urllib.request.Request(
            self.endpoint,
            data=body,
            headers={"content-type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout_s) as response:
                payload = response.read(8192).decode("utf-8", "replace")
        except (urllib.error.URLError, socket.timeout, TimeoutError) as exc:
            raise TimeoutError(type(exc).__name__) from exc
        return '"malicious": true' in payload.replace(" ", "").lower() or '"malicious":true' in payload.replace(" ", "").lower()


def json_dumps(payload: dict) -> bytes:
    import json

    return json.dumps(payload).encode("utf-8")


@dataclass
class Detector:
    judge: LLMJudge = field(default_factory=LLMJudge)
    enabled: bool = True

    def scan(self, text: str, privileged: bool = False) -> Scan:
        if not self.enabled:
            return Scan()
        findings = scan_rules(text)
        score = classifier_score(text)
        ambiguous = _AMBIGUOUS <= score < _HIT and not findings
        judge_error = False
        if score >= _HIT:
            findings.append(Finding("classifier", f"score {score:.2f}"))
        if ambiguous and privileged:
            if self.judge.configured:
                try:
                    if self.judge.judge(text):
                        findings.append(Finding("llm_judge", "judge"))
                except Exception:
                    judge_error = True
            else:
                findings.append(Finding("ambiguous_unjudged", "no judge configured"))
        return Scan(findings=findings, score=score, ambiguous=ambiguous, judge_error=judge_error)
