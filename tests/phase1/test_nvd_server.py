"""Test NVD MCP server — mocked HTTP to avoid hitting real API in CI."""

import pytest
from unittest.mock import AsyncMock, patch

from mcp_servers.nvd.server import get_cve_details, select_cvss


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
