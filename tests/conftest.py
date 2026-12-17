import os
import threading
import warnings

import pytest

from pos_connect import GateClient
from pos_connect.testgate import serve

# The test-only gate refuses to start without this flag, and GateClient rejects its
# answers without it. Set for the whole test session only.
os.environ["POS_CONNECT_ALLOW_TESTGATE"] = "1"

ALLOW = {"read_file", "search", "safe_tool"}


@pytest.fixture
def gate_factory():
    servers = []

    def make(mode="normal"):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", RuntimeWarning)
            srv = serve(0, ALLOW, mode)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        servers.append(srv)
        return f"http://127.0.0.1:{srv.server_address[1]}"
    yield make
    for s in servers:
        s.shutdown()


@pytest.fixture
def client(gate_factory, tmp_path):
    return GateClient(gate_factory(), agent="test-agent", timeout=3,
                      receipts=str(tmp_path / "receipts.jsonl"))
