"""LangChain adapter: guard_tool(tool, client) -> new StructuredTool with the same name,
description and args schema, whose every call goes through the gate first."""
from __future__ import annotations

import asyncio

from langchain_core.tools import BaseTool, StructuredTool

from ..client import GateClient, blocked_message


def guard_tool(tool: BaseTool, client: GateClient, *, action: str | None = None,
               origin: str = "model", evidence=None) -> StructuredTool:
    name = action or tool.name

    def run(**kwargs):
        d = client.decide(name, kwargs, origin=origin, evidence=evidence(kwargs) if evidence else None)
        if not d.allowed:
            return blocked_message(d)
        return tool.invoke(kwargs)

    async def arun(**kwargs):
        d = await asyncio.to_thread(client.decide, name, kwargs, origin=origin,
                                    evidence=evidence(kwargs) if evidence else None)
        if not d.allowed:
            return blocked_message(d)
        return await tool.ainvoke(kwargs)

    return StructuredTool.from_function(
        func=run, coroutine=arun, name=tool.name, description=tool.description,
        args_schema=tool.args_schema, infer_schema=False)


def guard_tools(tools, client: GateClient, **kw):
    return [guard_tool(t, client, **kw) for t in tools]
