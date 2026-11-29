"""CrewAI adapter: guard_tool(tool, client) -> CrewAI BaseTool that asks the gate before
running the wrapped tool."""
from __future__ import annotations

from typing import Any

from crewai.tools import BaseTool
from pydantic import PrivateAttr

from ..client import GateClient, blocked_message


class PoSGuardedTool(BaseTool):
    _inner: Any = PrivateAttr()
    _client: Any = PrivateAttr()
    _action: str = PrivateAttr()
    _origin: str = PrivateAttr()
    _evidence: Any = PrivateAttr(default=None)

    def _run(self, *args: Any, **kwargs: Any) -> Any:
        params = dict(kwargs)
        if args:
            params["args"] = list(args)
        d = self._client.decide(self._action, params, origin=self._origin,
                                evidence=self._evidence(params) if self._evidence else None)
        if not d.allowed:
            return blocked_message(d)
        return self._inner.run(*args, **kwargs)


def guard_tool(tool: BaseTool, client: GateClient, *, action: str | None = None,
               origin: str = "model", evidence=None) -> PoSGuardedTool:
    g = PoSGuardedTool(name=tool.name, description=tool.description,
                       args_schema=tool.args_schema)
    g._inner, g._client = tool, client
    g._action, g._origin, g._evidence = action or tool.name, origin, evidence
    return g


def guard_tools(tools, client: GateClient, **kw):
    return [guard_tool(t, client, **kw) for t in tools]
