"""
MCP servers used by the agents.
Each server is started as a subprocess communicating via stdio.
"""

import os
import sys

from langchain_mcp_adapters.client import MultiServerMCPClient


def get_mcp_client(server: str) -> MultiServerMCPClient:
    """
    Return a client for one server, named by its package in mcp_servers/.

    MCP passes only a few variables (HOME, PATH, ...) to stdio servers by
    default, so the environment is passed on explicitly. Without it, settings
    exported in the shell or set on a container never reach the servers.
    """
    return MultiServerMCPClient(
        {
            server: {
                "command": sys.executable,
                "args": ["-m", f"mcp_servers.{server}.server"],
                "transport": "stdio",
                "env": dict(os.environ),
            }
        }
    )
