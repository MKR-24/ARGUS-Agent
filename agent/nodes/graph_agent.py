"""Graph specialist sub-agent — queries Neo4j for attack paths."""

import logging
from langgraph.types import Command
from ..state import AgentState
from ..tools import get_mcp_client
from .utils import extract_tool_result
from agent.streaming import get_stream

logger = logging.getLogger(__name__)


async def graph_agent_node(state: AgentState) -> Command:
    """Calls Neo4j MCP server and writes graph findings to state."""

    stream = get_stream(state["alert_id"])
    if stream:
        await stream.emit(
            "agent_start",
            {
                "agent": "graph_agent",
                "message": "Traversing Neo4j attack graph",
                "icon": "🟢",
            },
        )

    service_id = state["service_id"]

    client = get_mcp_client("graph")

    try:
        tools = await client.get_tools()

        service_tool = next((t for t in tools if t.name == "get_service_info"), None)
        paths_tool = next((t for t in tools if t.name == "find_attack_paths"), None)

        service_info = extract_tool_result(
            await service_tool.ainvoke({"service_id": service_id})
        )
        paths_info = extract_tool_result(
            await paths_tool.ainvoke({"target_service_id": service_id})
        )
        paths = paths_info.get("paths", [])
        hop_count = min((p.get("hop_count") for p in paths), default=None)
        path_info = paths_info["reachable_from_internet"]
        logger.info(
            "Graph agent: service=%s reachable=%s hops=%s",
            service_id,
            path_info,
            hop_count,
        )
        if stream:
            await stream.emit(
                "agent_complete",
                {
                    "agent": "graph_agent",
                    "message": f"Reachable ={path_info},  hops={hop_count}",
                    "data": {"path": path_info, "hops": hop_count},
                },
            )

        return Command(
            update={
                "graph_findings": {
                    "service_info": service_info,
                    "reachable_from_internet": path_info,
                    "exposure": paths_info["exposure"],
                    "attack_paths": [p.get("path", []) for p in paths],
                    "hop_count": hop_count,
                    "success": True,
                }
            },
            goto="version_agent",
        )

    except Exception as e:
        logger.error("Graph agent failed: %s", e)
        if stream:
            await stream.emit(
                "agent_error",
                {
                    "agent": "graph_agent",
                    "message": f"Attack graph lookup failed: {e}",
                },
            )
        return Command(
            update={"graph_findings": {"success": False, "error": str(e)}},
            goto="version_agent",
        )
