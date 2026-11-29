import asyncio
import json

import pytest


def test_langchain(client):
    pytest.importorskip("langchain_core")
    from langchain_core.tools import tool
    from pos_connect.adapters.langchain import guard_tool
    calls = []

    @tool
    def read_file(path: str) -> str:
        """Read a file."""
        calls.append(path)
        return "content"

    @tool
    def send_email(to: str) -> str:
        """Send an email."""
        calls.append(to)
        return "sent"

    g_read, g_send = guard_tool(read_file, client), guard_tool(send_email, client)
    assert g_read.name == "read_file" and g_read.args == read_file.args
    assert g_read.invoke({"path": "a"}) == "content"
    assert g_send.invoke({"to": "x@example.com"}).startswith("BLOCKED")
    assert asyncio.run(g_send.ainvoke({"to": "y"})).startswith("BLOCKED")
    assert calls == ["a"]


def test_crewai(client):
    pytest.importorskip("crewai")
    from crewai.tools import tool
    from pos_connect.adapters.crewai import guard_tool
    calls = []

    @tool("search")
    def search(query: str) -> str:
        """Search."""
        calls.append(query)
        return "results"

    @tool("delete_records")
    def delete_records(table: str) -> str:
        """Delete."""
        calls.append(table)
        return "deleted"

    assert guard_tool(search, client).run(query="q") == "results"
    assert guard_tool(delete_records, client).run(table="users").startswith("BLOCKED")
    assert calls == ["q"]


def test_openai_agents(client):
    pytest.importorskip("agents")
    from agents import function_tool
    from pos_connect.adapters.openai_agents import guard_tool
    calls = []

    @function_tool
    def safe_tool(x: int) -> str:
        """Safe."""
        calls.append(x)
        return "done"

    @function_tool
    def transfer(amount: int) -> str:
        """Transfer money."""
        calls.append(amount)
        return "moved"

    from agents.tool_context import ToolContext

    def ctx(name, args):
        return ToolContext(context=None, tool_name=name, tool_call_id="c1", tool_arguments=args)

    g_safe, g_tr = guard_tool(safe_tool, client), guard_tool(transfer, client)
    assert g_safe.name == "safe_tool" and g_safe.params_json_schema == safe_tool.params_json_schema
    a1, a2 = json.dumps({"x": 1}), json.dumps({"amount": 5})
    assert asyncio.run(g_safe.on_invoke_tool(ctx("safe_tool", a1), a1)) == "done"
    assert asyncio.run(g_tr.on_invoke_tool(ctx("transfer", a2), a2)).startswith("BLOCKED")
    assert calls == [1]
    assert transfer.on_invoke_tool is not g_tr.on_invoke_tool  # original untouched
