"""@pos_guard - put any Python function (sync or async) behind the gate.

0.1.6 (F2 TOCTOU, H01-R R01/R02): before the gate is asked, every bound argument is
replaced by a snapshot made by client.snapshot():
  * strict mode (default): a validated, NFC-normalised copy limited to exact JSON-safe
    types (None, bool, int, finite float, str, list, tuple, dict with str keys), rebuilt from
    the canonical JSON (so a tuple arrives as a list). Any other
    type, a key collision after NFC, invalid Unicode or a non-finite float blocks the call
    locally (PARAMS_*) - the gate is not asked and the function does not run.
  * legacy mode (GateClient(strict_types=False)): copy.deepcopy; if the copy fails the call
    is blocked (PARAMS_NOT_COPYABLE). Objects whose __deepcopy__/__str__ lie are NOT bound in
    legacy mode - use strict mode.
The gate sees that snapshot, and the function is called with exactly that snapshot. Right
before the call the snapshot is hashed again; if it no longer matches the params_hash the
gate decided on, the call is blocked (PARAMS_CHANGED_AFTER_DECISION).
`self` / `cls` are passed through unchanged and are not sent to the gate.
"""
from __future__ import annotations

import copy
import functools
import inspect
from typing import Any, Callable

from .client import Decision, GateClient, ParamsNotAllowed, PoSBlocked, blocked_message



def _receiver_name(wrapper, fn: Callable, args) -> str | None:
    """0.1.7rc2 (H02-R02): name of the first parameter if args[0] is a genuine receiver of the
    guarded callable (an instance whose class defines `wrapper` as a method, or a class with
    `classmethod(wrapper)`). Decided by identity, never by the parameter name: a plain function
    parameter called `self` or `cls` is authorised like any other argument."""
    if wrapper is None or not args:
        return None
    try:
        first = next(iter(inspect.signature(fn).parameters.values()))
    except (StopIteration, TypeError, ValueError):
        return None
    if first.kind not in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD):
        return None
    obj = args[0]
    try:
        # type() never calls the object's own __getattribute__/__class__ (hostile objects)
        is_cls = issubclass(type(obj), type)
        mro = type.__dict__["__mro__"].__get__(obj) if is_cls else type.__dict__["__mro__"].__get__(type(obj))
        for klass in mro:
            for v in type.__dict__["__dict__"].__get__(klass).values():
                if not is_cls and v is wrapper:
                    return first.name
                if is_cls and type(v) is classmethod and v.__func__ is wrapper:
                    return first.name
    except Exception:
        return None
    return None


def _receiver_marker(obj) -> str:
    is_cls = issubclass(type(obj), type)
    t = obj if is_cls else type(obj)
    return ("class:" if is_cls else "instance:") + f"{t.__module__}.{t.__qualname__}"


def _bound_params(fn: Callable, args, kwargs, receiver: str | None = None) -> dict:
    """Arguments as sent to the gate, defaults applied. A genuine receiver (see _receiver_name)
    is bound by its type name ("instance:mod.Class" / "class:mod.Class"), not skipped."""
    try:
        sig = inspect.signature(fn)
        ba = sig.bind_partial(*args, **kwargs)
        ba.apply_defaults()
        var = {n for n, p in sig.parameters.items()
               if p.kind in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD)}
        # 0.1.7rc3 (H04-R02): an EMPTY *args / **kwargs carries nothing and is not sent (engine 1.1.2
        # cannot authorise a list value); a non-empty one is sent as list / object.
        return {k: (_receiver_marker(v) if k == receiver else v) for k, v in ba.arguments.items()
                if not (k in var and len(v) == 0)}
    except (TypeError, ValueError):
        return {"args": list(args), "kwargs": dict(kwargs)}


def _snap(client, value):
    snap = getattr(client, "snapshot", None)
    if snap is not None:
        return snap(value)
    if getattr(client, "strict_types", True):
        from .client import _dump, strict_copy
        import json as _json
        return _json.loads(_dump(strict_copy(value)))
    return copy.deepcopy(value)


def _fail(client):
    return ParamsNotAllowed("PARAMS_TYPE_NOT_ALLOWED" if getattr(client, "strict_types", True)
                            else "PARAMS_NOT_COPYABLE")


def snapshot_args(args: tuple, kwargs: dict, client=None, fn: Callable | None = None,
                  receiver: str | None = None) -> tuple[tuple, dict, bool]:
    """(args, kwargs, copied). Raises ParamsNotAllowed. With `fn`, defaults are applied FIRST
    (0.1.7rc2, H02-R01) and every argument - defaults included - is replaced by its approved
    canonical copy; only a genuine receiver (`receiver`, found by identity) is passed through.
    Without a client: deep copy (backwards compatible)."""
    if client is None:
        try:
            a, k = copy.deepcopy((tuple(args), dict(kwargs)))
            return a, k, True
        except Exception:
            raise ParamsNotAllowed("PARAMS_NOT_COPYABLE") from None
    if fn is not None:
        try:
            ba = inspect.signature(fn).bind_partial(*args, **kwargs)
            ba.apply_defaults()
        except (TypeError, ValueError):
            ba = None
        if ba is not None:
            try:
                for name in list(ba.arguments):
                    if name != receiver:
                        ba.arguments[name] = _snap(client, ba.arguments[name])
                return tuple(ba.args), dict(ba.kwargs), True
            except ParamsNotAllowed:
                raise
            except Exception:
                raise _fail(client) from None
    try:
        return tuple(_snap(client, a) for a in args), {k: _snap(client, v) for k, v in kwargs.items()}, True
    except ParamsNotAllowed:
        raise
    except Exception:
        raise _fail(client) from None


def local_block(action: str, code: str) -> Decision:
    return Decision(request_id="local", action=action, verdict="REJECT", reasons=(code,), local=True)


def changed_after_decision(client: GateClient, params: dict, d: Decision) -> Decision | None:
    """Return a local REJECT if params no longer hash to what the gate decided on."""
    try:
        try:
            _, h = client.prepare_params(params, action=d.action)
        except TypeError:   # duck-typed clients with the pre-rc3 signature
            _, h = client.prepare_params(params)
    except Exception:
        h = None
    if d.params_hash is None or h != d.params_hash:
        return Decision(request_id=d.request_id, action=d.action, verdict="REJECT",
                        reasons=("PARAMS_CHANGED_AFTER_DECISION",), local=True,
                        params_hash=d.params_hash)
    return None


def pos_guard(client: GateClient, action: str | None = None, *, origin: str = "model",
              on_block: str = "raise", evidence: Callable[[dict], list] | None = None):
    """Decorator. on_block = "raise" (PoSBlocked) or "message" (return text for the model).
    evidence(params) -> list of evidence hashes/dicts sent with each request (the real gate
    requires at least one piece of evidence per action). The callback gets a deep copy, so it
    cannot change what is authorised or executed."""
    if on_block not in ("raise", "message"):
        raise ValueError("on_block must be 'raise' or 'message'")

    def deco(fn: Callable) -> Callable:
        name = action or getattr(fn, "__name__", None) or getattr(getattr(fn, "func", None), "__name__", "tool")

        def _blocked(d):
            if on_block == "message":
                return blocked_message(d)
            raise PoSBlocked(d)

        if isinstance(fn, (functools.partial, functools.partialmethod)):
            # 0.1.7rc3 (H03-R): pre-bound partial arguments are invisible to the gate -> every call
            # is refused locally (PARAMS_PARTIAL_NOT_SUPPORTED); the gate is never asked
            import warnings
            warnings.warn("pos_guard: functools.partial is refused (pre-bound arguments would not be "
                          "authorised); guard a function that takes every argument", RuntimeWarning, stacklevel=2)

            def refused(*args, **kwargs):
                return _blocked(local_block(name, "PARAMS_PARTIAL_NOT_SUPPORTED"))
            refused.__pos_guarded__ = True
            return refused

        me = {}

        def _event(d, state, detail=None):
            rec = getattr(client, "record_event", None)
            if rec is not None:
                try:
                    rec(d, state, detail)
                except Exception:
                    pass

        def _prepare(args, kwargs):
            recv = _receiver_name(me.get("w"), fn, args)
            s_args, s_kwargs, _ = snapshot_args(args, kwargs, client, fn, recv)
            params = _bound_params(fn, s_args, s_kwargs, recv)
            ev = evidence(copy.deepcopy(params)) if evidence else None
            return s_args, s_kwargs, params, ev, recv

        if inspect.iscoroutinefunction(fn):
            @functools.wraps(fn)
            async def awrapper(*args, **kwargs):
                import asyncio
                try:
                    s_args, s_kwargs, params, ev, recv = _prepare(args, kwargs)
                except ParamsNotAllowed as e:
                    return _blocked(local_block(name, e.code))
                d = await asyncio.to_thread(client.decide, name, params, origin=origin, evidence=ev)
                if not d.allowed:
                    return _blocked(d)
                bad = changed_after_decision(client, _bound_params(fn, s_args, s_kwargs, recv), d)
                if bad is not None:
                    return _blocked(bad)
                _event(d, "authorized"); _event(d, "executed")
                try:
                    out = await fn(*s_args, **s_kwargs)
                except BaseException as exc:
                    _event(d, "failed", type(exc).__name__)
                    raise
                _event(d, "confirmed")
                return out
            awrapper.__pos_guarded__ = True
            me["w"] = awrapper
            return awrapper

        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            try:
                s_args, s_kwargs, params, ev, recv = _prepare(args, kwargs)
            except ParamsNotAllowed as e:
                return _blocked(local_block(name, e.code))
            d = client.decide(name, params, origin=origin, evidence=ev)
            if not d.allowed:
                return _blocked(d)
            bad = changed_after_decision(client, _bound_params(fn, s_args, s_kwargs, recv), d)
            if bad is not None:
                return _blocked(bad)
            _event(d, "authorized"); _event(d, "executed")
            try:
                out = fn(*s_args, **s_kwargs)
            except BaseException as exc:
                _event(d, "failed", type(exc).__name__)   # no retry: a new decision is required
                raise
            _event(d, "confirmed")
            return out
        wrapper.__pos_guarded__ = True
        me["w"] = wrapper
        return wrapper

    return deco


def guard_callable(client: GateClient, fn: Callable, action: str, *, origin: str = "model",
                   on_block: str = "raise", evidence=None) -> Callable:
    return pos_guard(client, action, origin=origin, on_block=on_block, evidence=evidence)(fn)


__all__ = ["pos_guard", "guard_callable", "snapshot_args"]
