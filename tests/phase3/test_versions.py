"""Version checks. A wrong "not_affected" hides a real problem."""

import pytest

from agent.versions import check_component, check_service, in_range


def entry(product="apache:log4j", version="*", update="*", **limits):
    return {"product": product, "version": version, "update": update, **limits}


@pytest.mark.parametrize(
    "version, limits, expected",
    [
        ("2.14.1", {"start_including": "2.13.0", "end_excluding": "2.15.0"}, True),
        ("2.15.0", {"start_including": "2.13.0", "end_excluding": "2.15.0"}, False),
        ("2.13.0", {"start_including": "2.13.0", "end_excluding": "2.15.0"}, True),
        ("2.13.0", {"start_excluding": "2.13.0", "end_excluding": "2.15.0"}, False),
        ("1.25.2", {"end_including": "1.25.2"}, True),
        ("1.25.3", {"end_including": "1.25.2"}, False),
        # Numbers, not strings: 1.9 is older than 1.21
        ("1.9", {"end_excluding": "1.21"}, True),
        ("1.21", {"end_excluding": "1.21.0"}, False),
        # A release candidate doesn't contain the final fix yet
        ("2.15.0-rc1", {"end_excluding": "2.15.0"}, True),
        # A patch level or distribution suffix comes after the release
        ("9.6p1", {"end_excluding": "9.6"}, False),
        ("9.2p1-2+deb12u3", {"end_excluding": "9.6"}, True),
        ("latest", {"end_excluding": "9.6"}, None),
        ("1.25.3", {"end_excluding": "r31"}, None),
    ],
)
def test_ranges(version, limits, expected):
    assert in_range(version, entry(**limits)) is expected


@pytest.mark.parametrize(
    "version, listed, update, expected",
    [
        ("9.3p1", "9.3", "p1", True),
        ("9.3p2", "9.3", "p1", False),
        ("9.3", "9.3", "-", True),
        ("9.3p2", "9.3", "-", False),
        ("8.3.0", "8.3.0", "*", True),
        ("2.0-beta9", "2.0", "beta9", True),
        ("1.0", "-", "*", None),
    ],
)
def test_exact_versions(version, listed, update, expected):
    assert in_range(version, entry(version=listed, update=update)) is expected


def component(version, products=("apache:log4j",)):
    return {"name": "Log4j", "version": version, "products": list(products)}


def test_affected_reports_highest_fix_of_overlapping_ranges():
    ranges = [entry(end_excluding="1.9.2"), entry(end_excluding="1.10.1")]
    result = check_component(component("1.5"), ranges)
    assert result["status"] == "affected"
    assert result["fixed_version"] == "1.10.1"


def test_incomparable_entry_never_clears_a_finding():
    ranges = [entry(end_excluding="2.0"), entry(version="-")]
    assert check_component(component("2.5"), ranges)["status"] == "unknown"


def test_product_missing_from_inventory_is_unknown():
    assert check_service([component("2.17.1")], [entry("vmware:spring_framework")]) == {
        "status": "unknown"
    }
    assert check_service([], [entry()]) == {"status": "unknown"}


def test_one_affected_component_is_enough():
    ranges = [entry(end_excluding="2.15.0")]
    result = check_service([component("2.17.1"), component("2.14.1")], ranges)
    assert result["installed_version"] == "2.14.1"


def test_a_version_nvd_lists_as_affected_is_no_fix():
    # CVE-2023-38408: everything before 9.3, plus 9.3 and 9.3p1
    ranges = [
        entry(end_excluding="9.3"),
        entry(version="9.3", update="-"),
        entry(version="9.3", update="p1"),
    ]
    result = check_component(component("9.2p1"), ranges)
    assert result["status"] == "affected"
    assert result["fixed_version"] is None
