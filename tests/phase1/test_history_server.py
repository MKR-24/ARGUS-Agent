"""Test the history MCP server with a stand-in for the Qdrant client."""

from types import SimpleNamespace

import pytest

from mcp_servers.history import server


@pytest.fixture
def qdrant_returns(monkeypatch):
    def install(*records):
        payloads = [
            {"id": f"scan-{i}", "date": date, "status": status}
            for i, (date, status) in enumerate(records)
        ]

        class FakeClient:
            def scroll(self, **kwargs):
                return [SimpleNamespace(payload=p) for p in payloads], None

        monkeypatch.setattr(server, "_client", FakeClient())

    return install


async def test_counts_open_and_closed(qdrant_returns):
    qdrant_returns(("2024-01-01", "fixed"), ("2025-01-01", "open"))
    result = await server.search_historical_scans("user-svc", "CVE-2021-44228")
    assert result["total_prior_findings"] == 2
    assert result["resolved"] == 1
    assert result["unresolved"] == 1


async def test_open_record_wins_over_a_newer_closed_one(qdrant_returns):
    qdrant_returns(("2024-01-01", "open"), ("2025-01-01", "fixed"))
    result = await server.search_historical_scans("user-svc", "CVE-2021-44228")
    assert result["prior_status"] == "open"
    assert result["latest_record"]["id"] == "scan-0"


async def test_latest_closed_record_decides(qdrant_returns):
    qdrant_returns(("2024-01-01", "accepted_risk"), ("2025-01-01", "fixed"))
    result = await server.search_historical_scans("user-svc", "CVE-2021-44228")
    assert result["prior_status"] == "fixed"


async def test_no_record_is_new(qdrant_returns):
    qdrant_returns()
    result = await server.search_historical_scans("user-svc", "CVE-2021-44228")
    assert result["prior_status"] == "new"


async def test_status_is_not_guessed_without_a_cve(qdrant_returns):
    qdrant_returns(("2025-01-01", "open"))
    result = await server.search_historical_scans("vault-01")
    assert result["prior_status"] is None
    assert result["total_prior_findings"] == 1


async def test_empty_service_id_rejected():
    assert "error" in await server.search_historical_scans(" ")
