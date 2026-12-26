"""MCP server: exact-match lookup of historical scan records."""

import os
import logging
from typing import Any

from dotenv import load_dotenv
from mcp.server.fastmcp import FastMCP
from qdrant_client import QdrantClient
from qdrant_client.http.exceptions import (
    ResponseHandlingException,
    UnexpectedResponse,
)
from qdrant_client.models import FieldCondition, Filter, MatchValue

load_dotenv()
logger = logging.getLogger(__name__)
mcp = FastMCP("history-server")

COLLECTION = os.environ.get("QDRANT_COLLECTION", "scan_history")

_client: QdrantClient | None = None


def get_client() -> QdrantClient:
    global _client
    if _client is None:
        _client = QdrantClient(url=os.environ["QDRANT_URL"])
    return _client


@mcp.tool()
async def search_historical_scans(
    service_id: str, cve_id: str | None = None
) -> dict[str, Any]:
    """
    Look up historical scan records for a service, optionally filtered by CVE.
    Returns the records, how many are open, and the status of the latest one:
    open, fixed, accepted_risk, false_positive, or new if there is none.
    """
    service_id = service_id.strip()
    if not service_id:
        return {"error": "service_id required"}
    must = [FieldCondition(key="service", match=MatchValue(value=service_id))]
    if cve_id:
        must.append(
            FieldCondition(key="cve", match=MatchValue(value=cve_id.strip().upper()))
        )

    try:
        results = get_client().scroll(
            collection_name=COLLECTION,
            scroll_filter=Filter(must=must),
            limit=100,
            with_payload=True,
        )[0]
    except ResponseHandlingException as e:
        logger.error("Qdrant is not reachable: %s", e)
        return {"error": "Qdrant is not reachable"}
    except UnexpectedResponse as e:
        if e.status_code != 404:
            raise
        logger.error("Qdrant collection missing: %s", e)
        return {"error": "Qdrant has no scan history, run scripts/seed_history.py"}
    records = sorted(
        (r.payload for r in results), key=lambda r: r["date"], reverse=True
    )
    open_records = [r for r in records if r["status"] == "open"]
    # An open record decides, however old it is: this alert belongs to it
    latest = next(iter(open_records or records), None)

    return {
        "service_id": service_id,
        "total_prior_findings": len(records),
        "resolved": len(records) - len(open_records),
        "unresolved": len(open_records),
        # Without a CVE the records may be about unrelated findings
        "prior_status": (latest["status"] if latest else "new") if cve_id else None,
        "latest_record": latest if cve_id else None,
        "records": records[:10],  # cap response size
    }


if __name__ == "__main__":
    mcp.run(transport="stdio")
