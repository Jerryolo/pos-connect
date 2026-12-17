"""OpenAI Agents SDK adapter: guard_tool(function_tool, client) -> copy of the FunctionTool whose
on_invoke_tool asks the gate first. Blocked calls return a message to the model; the tool never runs.

0.1.7rc1 (H01-R R07): the model's input JSON is parsed strictly (duplicate keys and NaN/Infinity
rejected), must be a JSON object, and is snapshotted (strict mode: validated + NFC). The
evidence callback gets a deep copy, so it cannot change what is authorised. The gate decides on
the snapshot, the snapshot is re-hashed before the call, and the inner tool receives exactly the
snapshot re-serialised as JSON - never the original input string."""
from __future__ import annotations

import asyncio
import copy
import json

from agents import FunctionTool

from ..client import GateClient, ParamsNotAllowed, blocked_message, parse_json_strict
from ..guard import changed_after_decision, local_block


def guard_tool(tool: FunctionTool, client: GateClient, *, action: str | None = None,
               origin: str = "model", evidence=None) -> FunctionTool:
    inner = tool.on_invoke_tool
    name = action or tool.name

    async def on_invoke(ctx, input_json: str):
        try:
            params = parse_json_strict(input_json) if input_json else {}
        except (TypeError, ValueError):
            return blocked_message(local_block(name, "PARAMS_NOT_JSON"))
        if not isinstance(params, dict):
            return blocked_message(local_block(name, "PARAMS_NOT_OBJECT"))
        try:
            snap = client.snapshot(params) if hasattr(client, "snapshot") else copy.deepcopy(params)
        except ParamsNotAllowed as e:
            return blocked_message(local_block(name, e.code))
        ev = evidence(copy.deepcopy(snap)) if evidence else None
        d = await asyncio.to_thread(client.decide, name, snap, origin=origin, evidence=ev)
        if not d.allowed:
            return blocked_message(d)
        bad = changed_after_decision(client, snap, d)
        if bad is not None:
            return blocked_message(bad)
        return await inner(ctx, json.dumps(snap, ensure_ascii=False, allow_nan=False))

    guarded = copy.copy(tool)
    guarded.on_invoke_tool = on_invoke
    return guarded


def guard_tools(tools, client: GateClient, **kw):
    return [guard_tool(t, client, **kw) for t in tools]
