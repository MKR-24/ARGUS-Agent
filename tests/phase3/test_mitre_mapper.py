from agent.mitre.mapper import map_to_mitre


def test_log4shell_maps_to_t1190():
    findings = {
        "cve_findings": {"description": "JNDI RCE via log4shell"},
        "graph_findings": {"reachable_from_internet": True, "hop_count": 3},
    }
    techniques = map_to_mitre(findings)
    ids = [t["technique_id"] for t in techniques]
    assert "T1190" in ids


def test_rce_maps_to_execution():
    findings = {
        "cve_findings": {"description": "Remote code execution via arbitrary code"},
        "graph_findings": {"reachable_from_internet": False},
    }
    techniques = map_to_mitre(findings)
    ids = [t["technique_id"] for t in techniques]
    assert "T1059" in ids or "T1203" in ids


def test_no_findings_returns_empty():
    techniques = map_to_mitre({})
    assert techniques == []


def test_resource_is_not_mistaken_for_rce():
    findings = {
        "cve_findings": {
            "description": "HTTP/2 allows a denial of service (server resource "
            "consumption)"
        },
        "graph_findings": {"reachable_from_internet": True},
    }
    ids = [t["technique_id"] for t in map_to_mitre(findings)]
    assert ids == ["T1190"]


def test_encryption_and_bypass_are_not_ransomware_or_uac():
    findings = {
        "cve_findings": {
            "description": "Attackers can bypass integrity checks of the encrypted "
            "SSH transport"
        },
    }
    assert map_to_mitre(findings) == []
