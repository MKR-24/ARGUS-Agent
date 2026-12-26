"""Test the graph MCP server with a stand-in for the Neo4j driver."""

import pytest

from mcp_servers.graph import server


class FakeSession:
    """Returns the given records. The exposure query gets its own answer."""

    def __init__(self, records, direct):
        self.records = records
        self.direct = direct

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def run(self, query, **params):
        if "AS direct" in query:
            return FakeSession([{"direct": self.direct}], None)
        return self

    async def single(self):
        return self.records[0] if self.records else None

    async def data(self):
        return self.records


@pytest.fixture
def neo4j_returns(monkeypatch):
    def install(records, direct=False):
        class FakeDriver:
            def session(self):
                return FakeSession(records, direct)

        monkeypatch.setattr(server, "_driver", FakeDriver())

    return install


async def test_service_info_for_existing_service(neo4j_returns):
    node = {
        "id": "user-svc",
        "name": "User Service",
        "type": "service",
        "version": "1.8.2",
        "language": "java",
        "owner": "identity",
        "criticality": "high",
    }
    components = [{"name": "Log4j", "version": "2.14.1", "products": ["apache:log4j"]}]
    neo4j_returns([{"s": node, "components": components}])
    assert await server.get_service_info("user-svc") == {
        **node,
        "components": components,
    }


async def test_service_info_for_missing_service(neo4j_returns):
    neo4j_returns([])
    assert "not found" in (await server.get_service_info("ghost-svc"))["error"]


async def test_attack_paths(neo4j_returns):
    neo4j_returns([{"path_nodes": ["internet", "lb-01"], "hops": 1}], direct=True)
    result = await server.find_attack_paths("lb-01")
    assert result["reachable_from_internet"] is True
    assert result["exposure"] == "direct"
    assert result["paths"][0]["path"] == ["internet", "lb-01"]


async def test_path_through_another_service_is_indirect(neo4j_returns):
    path = ["internet", "lb-01", "user-svc", "pg-main"]
    neo4j_returns([{"path_nodes": path, "hops": 3}], direct=False)
    assert (await server.find_attack_paths("pg-main"))["exposure"] == "indirect"


async def test_no_attack_path(neo4j_returns):
    neo4j_returns([])
    result = await server.find_attack_paths("admin-svc")
    assert result["reachable_from_internet"] is False
    assert result["exposure"] == "none"
    assert result["paths"] == []
