"""Test the graph MCP server with a stand-in for the Neo4j driver."""

import pytest

from mcp_servers.graph import server


class FakeSession:
    """Returns the given records and nothing else, like a Neo4j session."""

    def __init__(self, records):
        self.records = records

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def run(self, query, **params):
        return self

    async def single(self):
        return self.records[0] if self.records else None

    async def data(self):
        return self.records


@pytest.fixture
def neo4j_returns(monkeypatch):
    def install(records):
        class FakeDriver:
            def session(self):
                return FakeSession(records)

        monkeypatch.setattr(server, "_driver", FakeDriver())

    return install


async def test_service_info_for_existing_service(neo4j_returns):
    node = {
        "id": "user-svc",
        "name": "User Service",
        "type": "service",
        "version": "1.8.2",
        "language": "java",
    }
    neo4j_returns([{"s": node, "cves": ["CVE-2021-44228"]}])
    assert await server.get_service_info("user-svc") == {
        **node,
        "cves": ["CVE-2021-44228"],
    }


async def test_service_info_for_missing_service(neo4j_returns):
    neo4j_returns([])
    assert "not found" in (await server.get_service_info("ghost-svc"))["error"]


async def test_attack_paths(neo4j_returns):
    neo4j_returns([{"path_nodes": ["internet", "lb-01"], "hops": 1}])
    result = await server.find_attack_paths("lb-01")
    assert result["reachable_from_internet"] is True
    assert result["paths"][0]["path"] == ["internet", "lb-01"]


async def test_no_attack_path(neo4j_returns):
    neo4j_returns([])
    result = await server.find_attack_paths("admin-svc")
    assert result["reachable_from_internet"] is False
    assert result["paths"] == []
