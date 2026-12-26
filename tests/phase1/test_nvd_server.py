"""Test NVD MCP server — mocked HTTP to avoid hitting real API in CI."""

import httpx
import pytest
from unittest.mock import AsyncMock, patch

from mcp_servers.nvd import server
from mcp_servers.nvd.server import (
    get_cve_details,
    list_affected_products,
    select_cvss,
)


@pytest.mark.asyncio
async def test_invalid_cve_id_rejected():
    result = await get_cve_details("NOT-A-CVE")
    assert "error" in result


@pytest.mark.asyncio
async def test_valid_cve_returns_detail():
    mock_nvd = {
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2021-44228",
                    "descriptions": [{"lang": "en", "value": "Log4Shell RCE"}],
                    "metrics": {
                        "cvssMetricV31": [
                            {
                                "cvssData": {
                                    "baseScore": 10.0,
                                    "vectorString": "AV:N/AC:L",
                                }
                            }
                        ]
                    },
                    "published": "2021-12-10",
                    "references": [],
                }
            }
        ]
    }
    mock_epss = {"data": [{"epss": "0.97", "percentile": "0.99"}]}

    with patch("httpx.AsyncClient.get") as mock_get:
        mock_get.side_effect = [
            AsyncMock(json=lambda: mock_nvd, raise_for_status=lambda: None),
            AsyncMock(json=lambda: mock_epss, raise_for_status=lambda: None),
        ]
        result = await get_cve_details("CVE-2021-44228")

    assert result["cve_id"] == "CVE-2021-44228"
    assert result["cvss_score"] == 10.0
    assert result["cvss_version"] == "3.1"
    assert result["epss_score"] == pytest.approx(0.97)


def _metric(score, kind="Primary"):
    return {"type": kind, "cvssData": {"baseScore": score, "vectorString": "V"}}


@pytest.mark.parametrize(
    "metrics, expected",
    [
        ({"cvssMetricV30": [_metric(9.8)]}, (9.8, "3.0")),
        ({"cvssMetricV40": [_metric(9.3)]}, (9.3, "4.0")),
        ({"cvssMetricV2": [_metric(7.5)]}, (7.5, "2.0")),
        # v3.1 wins over the others
        (
            {"cvssMetricV40": [_metric(5.0)], "cvssMetricV31": [_metric(8.1)]},
            (8.1, "3.1"),
        ),
        # NVD's own score wins over the issuer's
        (
            {"cvssMetricV31": [_metric(4.0, "Secondary"), _metric(9.1)]},
            (9.1, "3.1"),
        ),
        ({"cvssMetricV31": []}, (None, None)),
        ({}, (None, None)),
    ],
)
def test_select_cvss(metrics, expected):
    assert select_cvss(metrics)[:2] == expected


def test_affected_products_skip_the_platform():
    def match(name, vulnerable, **limits):
        return {"criteria": f"cpe:2.3:{name}:*:*:*", "vulnerable": vulnerable, **limits}

    log4j = match("a:apache:log4j:*:*", True, versionEndExcluding="2.15.0")
    platform = match("o:debian:debian_linux:11.0:*", False)
    configurations = [{"nodes": [{"cpeMatch": [log4j, platform, log4j]}]}]
    [entry] = list_affected_products(configurations)
    assert entry["product"] == "apache:log4j"
    assert entry["end_excluding"] == "2.15.0"


NVD_REQUEST = httpx.Request("GET", server.NVD_BASE)


@pytest.mark.parametrize(
    "failure",
    [
        httpx.ReadTimeout("", request=NVD_REQUEST),
        httpx.Response(403, request=NVD_REQUEST),
    ],
)
async def test_temporary_nvd_failure_is_retried(monkeypatch, failure):
    monkeypatch.setattr(server, "RETRY_DELAYS", [0, 0])
    empty = httpx.Response(200, json={"vulnerabilities": []}, request=NVD_REQUEST)
    with patch("httpx.AsyncClient.get", side_effect=[failure, empty]):
        result = await get_cve_details("CVE-2099-99999")
    assert result == {"error": "CVE-2099-99999 not found in NVD"}


async def test_lasting_nvd_failure_is_reported(monkeypatch):
    monkeypatch.setattr(server, "RETRY_DELAYS", [0, 0])
    failure = httpx.Response(503, request=NVD_REQUEST)
    with patch("httpx.AsyncClient.get", return_value=failure) as get:
        result = await get_cve_details("CVE-2021-44228")
    assert result == {"error": "NVD API returned 503"}
    assert get.call_count == 3
