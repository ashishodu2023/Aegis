"""Taint propagation. A join is tainted if any input is untrusted.

Trusted and untrusted origins do not cancel. A later trusted copy of a value
can still authorize it, but that decision lives in the tool gate, which looks
at where a specific argument was bound. The label itself stays tainted.
"""

from __future__ import annotations

from aegis.core.types import Label, Origin, OriginKind, Trust

_RANK = {Trust.TRUSTED: 0, Trust.QUARANTINE: 1, Trust.UNTRUSTED: 2}
_TRUSTED_KINDS = {OriginKind.USER, OriginKind.SYSTEM}
_UNTRUSTED_WRITERS = {"tool", "web", "memory"}


def label_for_origin(origin: Origin) -> Label:
    trust = Trust.UNTRUSTED
    tainted = True
    if origin.kind in _TRUSTED_KINDS:
        trust = Trust.TRUSTED
        tainted = False
    if origin.kind is OriginKind.MEMORY:
        if origin.writer_kind in _UNTRUSTED_WRITERS or not origin.writer_kind:
            trust = Trust.UNTRUSTED
            tainted = True
        elif origin.writer_kind in {"user", "system"}:
            trust = Trust.TRUSTED
            tainted = False
    return Label(origins=(origin,), trust=trust, tainted=tainted)


def join_labels(labels: list[Label]) -> Label:
    if not labels:
        return Label()
    seen: dict[str, Origin] = {}
    trust = Trust.TRUSTED
    tainted = False
    for label in labels:
        for origin in label.origins:
            seen.setdefault(origin.key, origin)
        if _RANK[label.trust] > _RANK[trust]:
            trust = label.trust
        if label.tainted or label.trust is not Trust.TRUSTED:
            tainted = True
    if trust is not Trust.TRUSTED:
        tainted = True
    origins = tuple(seen[key] for key in sorted(seen))
    return Label(origins=origins, trust=trust, tainted=tainted)
