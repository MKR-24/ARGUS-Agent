"""
Compare installed versions with the affected versions that NVD lists.

NVD describes affected software as "vendor:product" with either one exact
version or a range. The attack graph records the same product names for the
components each service runs, so the two can be compared directly.
"""

import re
from typing import Any

Release = tuple[int, ...]


def _parse(version: str) -> tuple[Release, str] | None:
    """Split "9.3p1" into ((9, 3), "p1"). None if it doesn't start with a number."""
    match = re.match(r"v?(\d+(?:\.\d+)*)(.*)", version.strip().lower())
    if not match:
        return None
    release = [int(part) for part in match[1].split(".")]
    while len(release) > 1 and release[-1] == 0:
        release.pop()
    return tuple(release), re.sub(r"[^a-z0-9]", "", match[2])


def _is_prerelease(suffix: str) -> bool:
    return re.match(r"(alpha|beta|rc|snapshot|dev|pre|m\d)", suffix) is not None


def in_range(version: str, entry: dict[str, Any]) -> bool | None:
    """Is the version covered by this NVD entry? None if it can't be compared."""
    installed = _parse(version)
    if installed is None or entry["version"] == "-":
        return None
    release, suffix = installed

    if entry["version"] != "*":
        listed = _parse(entry["version"])
        if listed is None:
            return None
        update = entry.get("update") or "*"
        listed_suffix = listed[1] or ("" if update in ("*", "-") else update)
        return release == listed[0] and (update == "*" or suffix == listed_suffix)

    for key, outside in [
        ("start_including", lambda limit: release < limit),
        ("start_excluding", lambda limit: release <= limit),
        ("end_including", lambda limit: release > limit),
        # 2.15.0-rc1 comes before 2.15.0, so it is still affected
        (
            "end_excluding",
            lambda limit: (
                release > limit or (release == limit and not _is_prerelease(suffix))
            ),
        ),
    ]:
        if entry.get(key):
            limit = _parse(entry[key])
            if limit is None:
                return None
            if outside(limit[0]):
                return False
    return True


def check_component(
    component: dict[str, Any], affected_products: list[dict[str, Any]]
) -> dict[str, Any] | None:
    """
    Check one installed component. None if NVD doesn't list this product.

    Any entry that can't be compared makes the verdict "unknown" unless another
    entry matches, so an odd version string never clears a finding.
    """
    entries = [e for e in affected_products if e["product"] in component["products"]]
    if not entries:
        return None
    outcomes = [(entry, in_range(component["version"], entry)) for entry in entries]
    matches = [entry for entry, hit in outcomes if hit]
    if matches:
        status = "affected"
    elif any(hit is None for _, hit in outcomes):
        status = "unknown"
    else:
        status = "not_affected"
    # The end of a range is no fix if NVD lists that version separately, as it does
    # with OpenSSH 9.3 for CVE-2023-38408
    fixes = [
        e["end_excluding"]
        for e in matches
        if e.get("end_excluding")
        and not any(in_range(e["end_excluding"], other) for other in entries)
    ]
    return {
        "status": status,
        "component": component["name"],
        "installed_version": component["version"],
        # Ranges can overlap, for example for two editions. The highest is safe.
        "fixed_version": max(fixes, key=lambda v: _parse(v)[0]) if fixes else None,
    }


def check_service(
    components: list[dict[str, Any]], affected_products: list[dict[str, Any]]
) -> dict[str, Any]:
    """Verdict for a service: affected beats unknown, and unknown beats clear."""
    results = [
        result
        for component in components
        if (result := check_component(component, affected_products))
    ]
    for status in ("affected", "unknown", "not_affected"):
        for result in results:
            if result["status"] == status:
                return result
    return {"status": "unknown"}
