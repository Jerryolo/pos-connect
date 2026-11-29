"""OpenAI Agents SDK adapter: guard_tool(function_tool, client) -> copy of the FunctionTool whose
on_invoke_tool asks the gate first. Blocked calls return a message to the model; the tool never runs."""
from __future__ import annotations

import asyncio
import copy
import json

from agents import FunctionTool

from ..client import GateClient, blocked_message


def guard_tool(tool: FunctionTool, client: GateClient, *, action: str | None = None,
               origin: str = "model", evidence=None) -> FunctionTool:
    inner = tool.on_invoke_tool
    name = action or tool.name

    async def on_invoke(ctx, input_json: str):
        try:
            params = json.loads(input_json) if input_json else {}
            if not isinstance(params, dict):
                params = {"input": params}
        except (TypeError, ValueError):
            params = {"raw_input": str(input_json)[:2000]}
        d = await asyncio.to_thread(client.decide, name, params, origin=origin,
                                    evidence=evidence(params) if evidence else None)
        if not d.allowed:
            return blocked_message(d)
        return await inner(ctx, input_json)

    guarded = copy.copy(tool)
    guarded.on_invoke_tool = on_invoke
    return guarded


def guard_tools(tools, client: GateClient, **kw):
    return [guard_tool(t, client, **kw) for t in tools]
