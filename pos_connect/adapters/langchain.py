"""LangChain adapter: guard_tool(tool, client) -> new StructuredTool with the same name,
description and args schema, whose every call goes through the gate first."""
from __future__ import annotations

import asyncio

from langchain_core.tools import BaseTool, StructuredTool

from ..client import GateClient, blocked_message
from ..client import ParamsNotAllowed
from ..guard import changed_after_decision, local_block, snapshot_args
import copy


def guard_tool(tool: BaseTool, client: GateClient, *, action: str | None = None,
               origin: str = "model", evidence=None) -> StructuredTool:
    name = action or tool.name

    # 0.1.6: the tool gets exactly the snapshot the gate decided on (TOCTOU fix F2)
    def run(**kwargs):
        try:
            _, snap, _ = snapshot_args((), kwargs, client)
        except ParamsNotAllowed as e:
            return blocked_message(local_block(name, e.code))
        d = client.decide(name, snap, origin=origin, evidence=evidence(copy.deepcopy(snap)) if evidence else None)
        if not d.allowed:
            return blocked_message(d)
        bad = changed_after_decision(client, snap, d)
        if bad is not None:
            return blocked_message(bad)
        return tool.invoke(snap)

    async def arun(**kwargs):
        try:
            _, snap, _ = snapshot_args((), kwargs, client)
        except ParamsNotAllowed as e:
            return blocked_message(local_block(name, e.code))
        d = await asyncio.to_thread(client.decide, name, snap, origin=origin,
                                    evidence=evidence(copy.deepcopy(snap)) if evidence else None)
        if not d.allowed:
            return blocked_message(d)
        bad = changed_after_decision(client, snap, d)
        if bad is not None:
            return blocked_message(bad)
        return await tool.ainvoke(snap)

    return StructuredTool.from_function(
        func=run, coroutine=arun, name=tool.name, description=tool.description,
        args_schema=tool.args_schema, infer_schema=False)


def guard_tools(tools, client: GateClient, **kw):
    return [guard_tool(t, client, **kw) for t in tools]
