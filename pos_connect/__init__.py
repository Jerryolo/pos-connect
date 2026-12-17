"""PoS Connect - client plugin that puts AI agent tools behind a Proof-of-Silence
gate (HTTP contract pos-connect/1). Fail-closed. PoS = Proof-of-Silence."""
__version__ = "0.1.8"  # single source of the version (pyproject reads it)

from .client import (CONTRACT, ActionSpec, Decision, GateClient, PoSBlocked, blocked_message,
                     evidence_hash, evidence_item, params_hash, redact, strict_equal)
from .guard import guard_callable, pos_guard

__all__ = ["CONTRACT", "ActionSpec", "evidence_item", "strict_equal", "Decision", "GateClient", "PoSBlocked", "blocked_message",
           "evidence_hash", "params_hash", "redact", "pos_guard", "guard_callable", "__version__"]
