"""A CEL subset: boolean expressions over the tool-call context.

Supported: && || ! == != < > <= >= in, dotted fields, lists, strings,
numbers, true/false, and parentheses. A parse or evaluation error is a
policy error. Callers fail closed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass


class PolicyError(Exception):
    pass


@dataclass(frozen=True)
class Rule:
    rule_id: str
    effect: str
    expr: str
    reason: str
    ast: object


@dataclass
class PolicyPack:
    rules: list[Rule]
    source: str = ""

    def matches(self, ctx: dict) -> list[tuple[Rule, bool]]:
        found = []
        for rule in self.rules:
            try:
                found.append((rule, bool(evaluate_ast(rule.ast, ctx))))
            except PolicyError:
                raise
            except Exception as exc:
                raise PolicyError(f"rule {rule.rule_id} failed: {type(exc).__name__}") from exc
        return found


_TOKEN = re.compile(
    r"\s+|(?P<op>&&|\|\||==|!=|<=|>=)|(?P<sym>[!()<>.])|(?P<str>\"(?:\\.|[^\"])*\")"
    r"|(?P<num>-?\d+(?:\.\d+)?)|(?P<id>[A-Za-z_][A-Za-z0-9_]*)"
)


def _tokenize(expr: str) -> list[str]:
    tokens: list[str] = []
    pos = 0
    while pos < len(expr):
        match = _TOKEN.match(expr, pos)
        if not match:
            raise PolicyError(f"bad token at {pos}")
        pos = match.end()
        if match.group(0).strip() == "" and match.group("op") is None and match.lastgroup != "id":
            if match.group("op") or match.group("sym") or match.group("str") or match.group("num") or match.group("id"):
                pass
            else:
                continue
        if match.group(0).isspace():
            continue
        tokens.append(match.group(0))
    return tokens


class _Parser:
    def __init__(self, tokens: list[str]):
        self.tokens = tokens
        self.i = 0

    def peek(self) -> str | None:
        if self.i >= len(self.tokens):
            return None
        return self.tokens[self.i]

    def pop(self) -> str:
        token = self.peek()
        if token is None:
            raise PolicyError("unexpected end of expression")
        self.i += 1
        return token

    def parse(self):
        node = self._or()
        if self.peek() is not None:
            raise PolicyError(f"trailing token {self.peek()}")
        return node

    def _or(self):
        left = self._and()
        while self.peek() == "||":
            self.pop()
            left = ("or", left, self._and())
        return left

    def _and(self):
        left = self._not()
        while self.peek() == "&&":
            self.pop()
            left = ("and", left, self._not())
        return left

    def _not(self):
        if self.peek() == "!":
            self.pop()
            return ("not", self._not())
        return self._cmp()

    def _cmp(self):
        left = self._primary()
        op = self.peek()
        if op in {"==", "!=", "<", ">", "<=", ">=", "in"}:
            self.pop()
            return ("cmp", op, left, self._primary())
        return left

    def _primary(self):
        token = self.pop()
        if token == "(":
            node = self._or()
            if self.pop() != ")":
                raise PolicyError("missing )")
            return node
        if token.startswith('"'):
            return ("lit", _unescape(token[1:-1]))
        if token in {"true", "false"}:
            return ("lit", token == "true")
        if re.fullmatch(r"-?\d+(?:\.\d+)?", token):
            return ("lit", float(token) if "." in token else int(token))
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", token):
            return self._postfix(("name", token))
        raise PolicyError(f"unexpected {token}")

    def _postfix(self, node):
        while True:
            if self.peek() == ".":
                self.pop()
                name = self.pop()
                node = ("attr", node, name)
                continue
            if self.peek() == "(":
                self.pop()
                args = []
                if self.peek() != ")":
                    args.append(self._or())
                    while self.peek() == ",":
                        self.pop()
                        args.append(self._or())
                if self.pop() != ")":
                    raise PolicyError("missing )")
                node = ("call", node, tuple(args))
                continue
            if self.peek() == "[":
                raise PolicyError("use lists as literals only")
            return node


def _unescape(value: str) -> str:
    return value.replace('\\"', '"').replace("\\\\", "\\")


def parse_expr(expr: str):
    try:
        return _Parser(_tokenize(expr)).parse()
    except PolicyError:
        raise
    except Exception as exc:
        raise PolicyError(type(exc).__name__) from exc


def evaluate(expr: str, ctx: dict):
    return evaluate_ast(parse_expr(expr), ctx)


def evaluate_ast(node, ctx: dict):
    kind = node[0]
    if kind == "lit":
        return node[1]
    if kind == "name":
        if node[1] not in ctx:
            raise PolicyError(f"unknown name {node[1]}")
        return ctx[node[1]]
    if kind == "attr":
        base = evaluate_ast(node[1], ctx)
        name = node[2]
        if isinstance(base, dict) and name in base:
            return base[name]
        raise PolicyError(f"unknown field {name}")
    if kind == "not":
        return not evaluate_ast(node[1], ctx)
    if kind == "and":
        return bool(evaluate_ast(node[1], ctx)) and bool(evaluate_ast(node[2], ctx))
    if kind == "or":
        return bool(evaluate_ast(node[1], ctx)) or bool(evaluate_ast(node[2], ctx))
    if kind == "cmp":
        op, left, right = node[1], evaluate_ast(node[2], ctx), evaluate_ast(node[3], ctx)
        if op == "in":
            if not isinstance(right, (list, tuple, set)):
                raise PolicyError("in expects a list")
            return left in right
        if op == "==":
            return left == right
        if op == "!=":
            return left != right
        if op == "<":
            return left < right
        if op == ">":
            return left > right
        if op == "<=":
            return left <= right
        if op == ">=":
            return left >= right
    if kind == "call":
        fn = evaluate_ast(node[1], ctx)
        args = [evaluate_ast(arg, ctx) for arg in node[2]]
        if not callable(fn):
            raise PolicyError("not a function")
        return fn(*args)
    raise PolicyError("bad expression")


_RULE = re.compile(
    r'rule\s+"([^"]+)"\s*\{\s*(deny|allow|approve)\s+when\s+(.*?)\s+reason\s+"([^"]*)"\s*\}',
    re.S,
)


def load_policy_text(text: str) -> PolicyPack:
    cleaned = []
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        cleaned.append(line)
    body = "\n".join(cleaned)
    rules: list[Rule] = []
    for match in _RULE.finditer(body):
        rule_id, effect, expr, reason = match.groups()
        expr = " ".join(expr.split())
        try:
            ast = parse_expr(expr)
        except PolicyError as exc:
            raise PolicyError(f"rule {rule_id}: {exc}") from exc
        rules.append(Rule(rule_id, effect, expr, reason, ast))
    if not rules:
        raise PolicyError("policy has no rules")
    return PolicyPack(rules=rules, source=text)


DEFAULT_POLICY = """
# Extra denies. The kernel taint-to-sink rule does not live here and cannot be turned off.

rule "session-budget" {
  deny when session.over_budget
  reason "session budget exceeded"
}

rule "egress-secret" {
  deny when secret.present && tool.egress
  reason "secret in an egress tool argument"
}
"""
