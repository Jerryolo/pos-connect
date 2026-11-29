"""@pos_guard - put any Python function (sync or async) behind the gate."""
from __future__ import annotations

import functools
import inspect
from typing import Any, Callable

from .client import GateClient, PoSBlocked, blocked_message


def _bound_params(fn: Callable, args, kwargs) -> dict:
    try:
        ba = inspect.signature(fn).bind_partial(*args, **kwargs)
        ba.apply_defaults()
        return {k: v for k, v in ba.arguments.items() if k not in ("self", "cls")}
    except (TypeError, ValueError):
        return {"args": list(args), "kwargs": dict(kwargs)}


def pos_guard(client: GateClient, action: str | None = None, *, origin: str = "model",
              on_block: str = "raise", evidence: Callable[[dict], list] | None = None):
    """Decorator. on_block = "raise" (PoSBlocked) or "message" (return text for the model).
    evidence(params) -> list of evidence hashes/dicts sent with each request (the real gate
    requires at least one piece of evidence per action)."""
    if on_block not in ("raise", "message"):
        raise ValueError("on_block must be 'raise' or 'message'")

    def deco(fn: Callable) -> Callable:
        name = action or fn.__name__

        def _blocked(d):
            if on_block == "message":
                return blocked_message(d)
            raise PoSBlocked(d)

        if inspect.iscoroutinefunction(fn):
            @functools.wraps(fn)
            async def awrapper(*args, **kwargs):
                import asyncio
                params = _bound_params(fn, args, kwargs)
                d = await asyncio.to_thread(client.decide, name, params, origin=origin,
                                            evidence=evidence(params) if evidence else None)
                if not d.allowed:
                    return _blocked(d)
                return await fn(*args, **kwargs)
            awrapper.__pos_guarded__ = True
            return awrapper

        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            params = _bound_params(fn, args, kwargs)
            d = client.decide(name, params, origin=origin,
                              evidence=evidence(params) if evidence else None)
            if not d.allowed:
                return _blocked(d)
            return fn(*args, **kwargs)
        wrapper.__pos_guarded__ = True
        return wrapper

    return deco


def guard_callable(client: GateClient, fn: Callable, action: str, *, origin: str = "model",
                   on_block: str = "raise", evidence=None) -> Callable:
    return pos_guard(client, action, origin=origin, on_block=on_block, evidence=evidence)(fn)


__all__ = ["pos_guard", "guard_callable"]
