"""PoS Connect - one universal plugin that puts any AI agent tool behind a
Proof-of-Silence gate (HTTP contract pos-connect/1). Fail-closed."""
from .client import (CONTRACT, Decision, GateClient, PoSBlocked, blocked_message,
                     evidence_hash, params_hash, redact)
from .guard import guard_callable, pos_guard

__version__ = "0.1.2"
__all__ = ["CONTRACT", "Decision", "GateClient", "PoSBlocked", "blocked_message",
           "evidence_hash", "params_hash", "redact", "pos_guard", "guard_callable", "__version__"]
