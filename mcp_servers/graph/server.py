import functools
import os
import logging
from typing import Any
from dotenv import load_dotenv
from mcp.server.fastmcp import FastMCP
from neo4j import AsyncGraphDatabase
from neo4j.exceptions import AuthError, ServiceUnavailable

from .models import AttackPath, ServiceInfo

load_dotenv()
logger = logging.getLogger(__name__)

mcp = FastMCP("graph-server")
_driver = None


def get_driver():
    global _driver
    if _driver is None:
        _driver = AsyncGraphDatabase.driver(
            os.environ["NEO4J_URI"],
            auth=(os.environ["NEO4J_USER"], os.environ["NEO4J_PASSWORD"]),
        )
    return _driver


def explain_connection_errors(tool):
    """Return a short reason for the report, and log the full error."""

    @functools.wraps(tool)
    async def wrapper(*args, **kwargs):
        try:
            return await tool(*args, **kwargs)
        except ServiceUnavailable as e:
            logger.error("Neo4j is not reachable: %s", e)
            return {"error": "Neo4j is not reachable"}
        except AuthError as e:
            logger.error("Neo4j login failed: %s", e)
            return {"error": "Neo4j rejected the username or password"}

    return wrapper


@mcp.tool()
@explain_connection_errors
async def get_service_info(service_id: str) -> dict[str, Any]:
    # Sanitise input — Neo4j uses parameterised queries so injection is prevented,
    # but we still reject obvious garbage early.
    service_id = service_id.strip()
    if not service_id or len(service_id) > 100:
        return {"error": "Invalid service_id"}
    async with get_driver().session() as session:
        res = await session.run(
            """
            MATCH (s:Node {id:$sid})
            OPTIONAL MATCH (s)-[:RUNS]->(c:Component)
            RETURN s, collect(properties(c)) AS components
        """,
            sid=service_id,
        )
        record = await res.single()
        if not record:
            return {"error": f"Service '{service_id}' not found"}
        node = record["s"]
        return ServiceInfo(
            id=node["id"],
            name=node["name"],
            type=node["type"],
            version=node.get("version"),
            language=node.get("language"),
            owner=node.get("owner"),
            criticality=node.get("criticality"),
            components=record["components"],
        ).model_dump()


@mcp.tool()
@explain_connection_errors
async def find_attack_paths(target_service_id: str) -> dict[str, Any]:
    """
    Find shortest attack paths from the internet to the target service.
    Returns paths with hop count, an internet reachability flag, and exposure:
    "direct" if only load balancers and gateways are in between, "indirect" if
    an attacker would first have to take over another service, else "none".
    """
    target_service_id = target_service_id.strip()
    if not target_service_id:
        return {"error": "target_service_id required"}
    async with get_driver().session() as session:
        res = await session.run(
            """
            MATCH path=shortestPath(
                (internet:Node {id: 'internet'})-[:CONNECTS_TO*]->(target:Node {id: $tid})
            )
            RETURN [n IN nodes(path) | n.id] AS path_nodes, length(path) AS hops
            LIMIT 5
            """,
            tid=target_service_id,
        )
        records = await res.data()
        res = await session.run(
            """
            RETURN EXISTS {
                MATCH path=(:Node {id: 'internet'})
                    -[:CONNECTS_TO*1..6]->(:Node {id: $tid})
                WHERE all(n IN nodes(path)[1..-1] WHERE n.type IN $proxies)
            } AS direct
            """,
            tid=target_service_id,
            proxies=["network", "gateway"],
        )
        direct = (await res.single())["direct"]

    if not records:
        return {
            "paths": [],
            "reachable_from_internet": False,
            "exposure": "none",
            "message": f"No path from internet to '{target_service_id}'",
        }
    paths = [
        AttackPath(
            path=r["path_nodes"],
            hop_count=r["hops"],
            reachable_from_internet=True,
        ).model_dump()
        for r in records
    ]
    return {
        "paths": paths,
        "reachable_from_internet": True,
        "exposure": "direct" if direct else "indirect",
    }


if __name__ == "__main__":
    mcp.run(transport="stdio")
