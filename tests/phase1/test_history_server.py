"""Test the history MCP server with a stand-in for the Qdrant client."""

from types import SimpleNamespace

from mcp_servers.history import server


async def test_counts_resolved_and_unresolved(monkeypatch):
    payloads = [{"resolved": True}, {"resolved": False}, {"resolved": False}]

    class FakeClient:
        def scroll(self, **kwargs):
            return [SimpleNamespace(payload=p) for p in payloads], None

    monkeypatch.setattr(server, "_client", FakeClient())
    result = await server.search_historical_scans("user-svc", "CVE-2021-44228")
    assert result["total_prior_findings"] == 3
    assert result["resolved"] == 1
    assert result["unresolved"] == 2


async def test_empty_service_id_rejected():
    assert "error" in await server.search_historical_scans(" ")
