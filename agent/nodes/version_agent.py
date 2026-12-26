"""
Version sub-agent: is the installed version actually affected?
Compares the service's components with the versions NVD lists for the CVE.
"""

import logging

from langgraph.types import Command

from agent.streaming import get_stream

from ..state import AgentState
from ..versions import check_service

logger = logging.getLogger(__name__)


async def version_agent_node(state: AgentState) -> Command:
    """Write the version verdict to state. Needs no tool calls of its own."""
    stream = get_stream(state["alert_id"])
    if stream:
        await stream.emit(
            "agent_start",
            {
                "agent": "version_agent",
                "message": "Comparing installed and affected versions",
                "icon": "🟢",
            },
        )

    if not state.get("cve_id"):
        findings = {"status": None}
        message = "No CVE to check"
    else:
        service = state.get("graph_findings", {}).get("service_info", {})
        findings = check_service(
            service.get("components", []),
            state.get("cve_findings", {}).get("affected_products", []),
        )
        message = {
            "affected": "Installed version is affected",
            "not_affected": "Installed version is not affected",
            "unknown": "Installed version could not be checked",
        }[findings["status"]]
        if findings.get("component"):
            message += f": {findings['component']} {findings['installed_version']}"

    logger.info("Version agent: %s", message)
    if stream:
        await stream.emit(
            "agent_complete",
            {"agent": "version_agent", "message": message, "data": findings},
        )
    return Command(update={"version_findings": findings}, goto="history_agent")
