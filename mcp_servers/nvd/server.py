"""MCP server — NVD CVE lookup with EPSS enrichment."""

import asyncio
import os
import logging
from typing import Any

import httpx
from dotenv import load_dotenv
from mcp.server.fastmcp import FastMCP
from pydantic import BaseModel

from .models import CVEDetail

load_dotenv()
logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"))
logger = logging.getLogger(__name__)

NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_BASE = "https://api.first.org/data/v1/epss"
API_KEY = os.environ.get(
    "NVD_API_KEY"
)  # getenv not environ so it doesn't crash if absent

mcp = FastMCP("nvd-server")


# Newest v3 first, because the severity thresholds are based on v3 scores.
# Many CVEs have only a v3.0 or v4.0 score, and old ones only v2.
CVSS_METRICS = [
    ("cvssMetricV31", "3.1"),
    ("cvssMetricV30", "3.0"),
    ("cvssMetricV40", "4.0"),
    ("cvssMetricV2", "2.0"),
]


def select_cvss(metrics: dict) -> tuple[float | None, str | None, str | None]:
    """Return (score, version, vector) from the best metric NVD has."""
    for key, version in CVSS_METRICS:
        # "Primary" is NVD's own score; "Secondary" comes from the CVE's issuer
        entries = sorted(
            metrics.get(key) or [], key=lambda m: m.get("type") != "Primary"
        )
        for entry in entries:
            data = entry.get("cvssData", {})
            if data.get("baseScore") is not None:
                return data["baseScore"], version, data.get("vectorString")
    return None, None, None


def list_affected_products(configurations: list[dict]) -> list[dict[str, Any]]:
    """
    Flatten NVD's configurations into {product, version, range limits} entries.
    CPE names look like cpe:2.3:a:apache:log4j:2.0:beta9:...
    """
    entries = []
    for configuration in configurations:
        for node in configuration.get("nodes", []):
            for match in node.get("cpeMatch", []):
                if not match.get("vulnerable"):
                    continue  # the platform it runs on, not the affected product
                part = match["criteria"].split(":")
                entry = {
                    "product": f"{part[3]}:{part[4]}",
                    "version": part[5],
                    "update": part[6],
                    "start_including": match.get("versionStartIncluding"),
                    "start_excluding": match.get("versionStartExcluding"),
                    "end_including": match.get("versionEndIncluding"),
                    "end_excluding": match.get("versionEndExcluding"),
                }
                if entry not in entries:
                    entries.append(entry)
    return entries


# NVD often times out, and uses 403 as well as 429 for rate limiting
RETRY_STATUSES = {403, 429, 500, 502, 503, 504}
RETRY_DELAYS = [2, 6]  # seconds


async def _get_with_retry(client: httpx.AsyncClient, url: str, **kwargs):
    """GET that retries temporary failures, then raises the last one."""
    for delay in [*RETRY_DELAYS, None]:
        try:
            response = await client.get(url, **kwargs)
            response.raise_for_status()
            return response
        except httpx.HTTPStatusError as e:
            if delay is None or e.response.status_code not in RETRY_STATUSES:
                raise
        except httpx.RequestError:
            if delay is None:
                raise
        await asyncio.sleep(delay)


class CVELookupInput(BaseModel):
    cve_id: str


@mcp.tool()
async def get_cve_details(cve_id: str) -> dict[str, Any]:
    """
    Fetch CVE details from NVD and enrich with EPSS probability score.
    Returns CVSS severity, description, 30-day exploit probability, affected
    versions, and whether CISA lists the CVE as exploited.
    """
    # Validate format before hitting the API — prevents injection via CVE ID field
    cve_id = cve_id.strip().upper()
    if not cve_id.startswith("CVE-"):
        return {"error": f"Invalid CVE ID format: {cve_id}"}

    headers = {"User-Agent": "soc-agent/1.0"}
    if API_KEY:
        headers["apiKey"] = API_KEY  # header, not query param

    async with httpx.AsyncClient(timeout=15.0) as client:
        # NVD lookup
        try:
            nvd_resp = await _get_with_retry(
                client, NVD_BASE, params={"cveId": cve_id}, headers=headers
            )
        except httpx.HTTPStatusError as e:
            logger.error("NVD API error for %s: %s", cve_id, e.response.status_code)
            return {"error": f"NVD API returned {e.response.status_code}"}
        except httpx.RequestError as e:
            logger.error("NVD network error: %r", e)
            return {"error": "NVD API unreachable"}

        nvd_data = nvd_resp.json()
        vulns = nvd_data.get("vulnerabilities", [])
        if not vulns:
            return {"error": f"{cve_id} not found in NVD"}

        cve_item = vulns[0]["cve"]
        descriptions = cve_item.get("descriptions", [])
        desc = next(
            (d["value"] for d in descriptions if d["lang"] == "en"), "No description"
        )

        cvss_score, cvss_version, cvss_vector = select_cvss(cve_item.get("metrics", {}))

        refs = [r["url"] for r in cve_item.get("references", [])[:5]]  # cap at 5

        # EPSS lookup
        epss_score = epss_percentile = None
        try:
            epss_resp = await client.get(EPSS_BASE, params={"cve": cve_id})
            epss_resp.raise_for_status()
            epss_data = epss_resp.json().get("data", [])
            if epss_data:
                epss_score = float(epss_data[0].get("epss", 0))
                epss_percentile = float(epss_data[0].get("percentile", 0))
        except Exception as e:
            logger.warning("EPSS lookup failed for %s: %s", cve_id, e)
            # Non-fatal — return CVE data without EPSS

        result = CVEDetail(
            cve_id=cve_id,
            description=desc,
            cvss_score=cvss_score,
            cvss_version=cvss_version,
            cvss_vector=cvss_vector,
            epss_score=epss_score,
            epss_percentile=epss_percentile,
            published=cve_item.get("published"),
            known_exploited_since=cve_item.get("cisaExploitAdd"),
            affected_products=list_affected_products(
                cve_item.get("configurations", [])
            ),
            references=refs,
        )
        return result.model_dump()


if __name__ == "__main__":
    mcp.run(transport="stdio")
