"""CVE specialist sub-agent — fetches CVE details and EPSS score."""

import logging
from langgraph.types import Command
from ..state import AgentState
from ..tools import get_mcp_client
from .utils import extract_tool_result
from agent.streaming import get_stream

logger = logging.getLogger(__name__)


async def cve_agent_node(state: AgentState) -> Command:
    """Calls NVD MCP server and writes findings to state."""
    stream = get_stream(state["alert_id"])
    if stream:
        await stream.emit(
            "agent_start",
            {
                "agent": "cve_agent",
                "message": "Querying NVD API and EPSS scores",
                "icon": "🔴",
            },
        )

    cve_id = state.get("cve_id")

    if not cve_id:
        logger.info("CVE agent: no CVE ID in alert, skipping")
        return Command(
            update={"cve_findings": {"skipped": True, "reason": "No CVE ID"}},
            goto="graph_agent",
        )

    client = get_mcp_client("nvd")

    try:
        tools = await client.get_tools()
        cve_tool = next((t for t in tools if t.name == "get_cve_details"), None)

        if not cve_tool:
            raise ValueError("get_cve_details tool not found")

        result = extract_tool_result(await cve_tool.ainvoke({"cve_id": cve_id}))
        cvss = result.get("cvss_score")
        epss = result.get("epss_score")
        logger.info(
            "CVE agent: got CVSS=%.1f EPSS=%.3f for %s",
            cvss or 0,
            epss or 0,
            cve_id,
        )
        if stream:
            await stream.emit(
                "agent_complete",
                {
                    "agent": "cve_agent",
                    "message": f"CVE data retrieved: CVSS={cvss} EPSS={epss}",
                    "data": {"cvss": cvss, "epss": epss},
                },
            )

        return Command(
            update={
                "cve_findings": {
                    "cve_id": cve_id,
                    "cvss_score": cvss,
                    "cvss_version": result.get("cvss_version"),
                    "epss_score": epss,
                    "description": result.get("description"),
                    "published": result.get("published"),
                    "known_exploited_since": result.get("known_exploited_since"),
                    "affected_products": result.get("affected_products", []),
                    "success": cvss is not None,
                }
            },
            goto="graph_agent",
        )

    except Exception as e:
        logger.error("CVE agent failed: %s", e)
        if stream:
            await stream.emit(
                "agent_error",
                {
                    "agent": "cve_agent",
                    "message": f"CVE lookup failed: {e}",
                },
            )
        return Command(
            update={"cve_findings": {"success": False, "error": str(e)}},
            goto="graph_agent",
        )
