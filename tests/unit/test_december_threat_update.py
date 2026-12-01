"""Guard the November 5 to December 1, 2026 intelligence refresh."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from agentsec.detectors.shai_hulud import ShaiHuludDetector
from agentsec.engine.discovery import DiscoveryLimits
from agentsec.engine.runner import run_scan
from agentsec.threat_db import load_bundled_database

ROOT = Path(__file__).parents[2]
REVIEWED = "2026-12-01"


def _yaml(path: str) -> Any:
    return yaml.safe_load((ROOT / path).read_text(encoding="utf-8"))


ADVISORIES: list[tuple[str, str, str, str, str]] = [
    (
        "GHSA-6hqx-gqrx-c5r2",
        "mcp-server-git < 2026.11.11",
        "2026.11.11",
        "2026-11-11",
        "https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-6hqx-gqrx-c5r2",
    ),
    (
        "GHSA-q74p-4wrc-q7w6",
        "mcp-server-git >= 2026.10.28, < 2026.11.11",
        "2026.11.11",
        "2026-11-11",
        "https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-q74p-4wrc-q7w6",
    ),
    (
        "GHSA-9vjp-x34c-xg6v",
        "mcp-server-git >= 2026.11.4, < 2026.11.18",
        "2026.11.18",
        "2026-11-18",
        "https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-9vjp-x34c-xg6v",
    ),
    (
        "GHSA-pm7p-vphh-2cg7",
        "mcp-server-git < 2026.11.18",
        "2026.11.18",
        "2026-11-18",
        "https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-pm7p-vphh-2cg7",
    ),
    (
        "GHSA-r2q8-f657-4r56",
        "mcp-server-git < 2026.11.18",
        "2026.11.18",
        "2026-11-18",
        "https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-r2q8-f657-4r56",
    ),
    (
        "GHSA-8wv7-r664-7594",
        "mcp-server-git < 2026.11.18",
        "2026.11.18",
        "2026-11-18",
        "https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-8wv7-r664-7594",
    ),
    (
        "GHSA-87qg-cmw8-jc5m",
        "mcp-server-git < 2026.11.18",
        "2026.11.18",
        "2026-11-18",
        "https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-87qg-cmw8-jc5m",
    ),
    (
        "GHSA-h2g3-rwxm-xfm3",
        "mcp-server-git >= 2026.11.4, < 2026.11.18",
        "2026.11.18",
        "2026-11-18",
        "https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-h2g3-rwxm-xfm3",
    ),
    (
        "GHSA-6663-fm5v-gqm5",
        "mcp-server-git < 2026.11.27",
        "2026.11.27",
        "2026-11-27",
        "https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-6663-fm5v-gqm5",
    ),
    (
        "GHSA-f33v-89w7-f9vc",
        "mcp-server-git < 2026.11.27",
        "2026.11.27",
        "2026-11-27",
        "https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-f33v-89w7-f9vc",
    ),
    (
        "GHSA-wvv2-676g-r57j",
        "mcp-server-git >= 2026.11.4, < 2026.11.27",
        "2026.11.27",
        "2026-11-27",
        "https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-wvv2-676g-r57j",
    ),
    (
        "GHSA-3whj-m8jj-x97q",
        "mcp-server-git < 2026.11.27",
        "2026.11.27",
        "2026-11-27",
        "https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-3whj-m8jj-x97q",
    ),
    (
        "GHSA-5pwg-5xfw-x322",
        "mcp-server-git < 2026.11.27",
        "2026.11.27",
        "2026-11-27",
        "https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-5pwg-5xfw-x322",
    ),
    (
        "GHSA-qf89-h82f-h5r5",
        "mcp-server-git >= 2026.11.4, < 2026.11.27",
        "2026.11.27",
        "2026-11-27",
        "https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-qf89-h82f-h5r5",
    ),
    (
        "GHSA-f9hh-cmx9-2f23",
        "mcp-server-fetch >= 0.6.1, < 2026.11.11",
        "2026.11.11",
        "2026-11-11",
        "https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-f9hh-cmx9-2f23",
    ),
    (
        "CVE-2026-134492",
        "mcp-server-fetch >= 2026.10.10, < 2026.11.11",
        "2026.11.11",
        "2026-11-11",
        "https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-3rxj-6jhw-qfv7",
    ),
    (
        "GHSA-g7v6-hfx3-8rv6",
        "mcp-server-fetch >= 2026.10.10, < 2026.11.27",
        "2026.11.27",
        "2026-11-27",
        "https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-g7v6-hfx3-8rv6",
    ),
    (
        "GHSA-p9cv-8g75-4xcg",
        "@modelcontextprotocol/server-filesystem < 2.3.0; >= 2025.1.14, <= 2026.8.31",
        "2.3.0",
        "2026-11-11",
        "https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-p9cv-8g75-4xcg",
    ),
    (
        "GHSA-7m4x-rv66-mxhh",
        "@modelcontextprotocol/server-filesystem < 2.3.0; >= 2025.1.14, <= 2026.8.31",
        "2.3.0",
        "2026-11-11",
        "https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-7m4x-rv66-mxhh",
    ),
    (
        "GHSA-rq2p-q7c4-6g27",
        "@modelcontextprotocol/server-filesystem < 2.4.0; >= 2025.1.14, <= 2026.8.31",
        "2.4.0",
        "2026-11-18",
        "https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-rq2p-q7c4-6g27",
    ),
    (
        "GHSA-48j5-hj63-c82c",
        "@modelcontextprotocol/server-memory >= 1.0.0, < 2.2.2",
        "2.2.2",
        "2026-11-27",
        "https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-48j5-hj63-c82c",
    ),
    (
        "GHSA-38j4-j742-j7r3",
        "@modelcontextprotocol/server-everything < 2.3.1; >= 2026.1.14, <= 2026.8.31",
        "2.3.1",
        "2026-11-18",
        "https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-38j4-j742-j7r3",
    ),
    (
        "GHSA-h9j8-vj8g-v3gg",
        "@modelcontextprotocol/inspector >= 2.0.0, <= 2.13.0",
        "2.14.0",
        "2026-11-05",
        "https://github.com/modelcontextprotocol/inspector/security/advisories/GHSA-h9j8-vj8g-v3gg",
    ),
    (
        "GHSA-rwv7-mh2c-ff2p",
        "@modelcontextprotocol/inspector >= 2.0.0, <= 2.13.0",
        "2.14.0",
        "2026-11-05",
        "https://github.com/modelcontextprotocol/inspector/security/advisories/GHSA-rwv7-mh2c-ff2p",
    ),
    (
        "GHSA-9w48-x22j-rrm7",
        "@modelcontextprotocol/inspector >= 2.0.0, <= 2.14.0",
        "2.15.0",
        "2026-11-12",
        "https://github.com/modelcontextprotocol/inspector/security/advisories/GHSA-9w48-x22j-rrm7",
    ),
    (
        "GHSA-3xgv-mvj6-g78r",
        (
            "@modelcontextprotocol/inspector >= 2.7.0, <= 2.15.0; <= 1.0.5; "
            "@modelcontextprotocol/inspector-server <= 1.0.5"
        ),
        "2.x: 2.16.0; 1.x: 1.0.6",
        "2026-11-18",
        "https://github.com/modelcontextprotocol/inspector/security/advisories/GHSA-3xgv-mvj6-g78r",
    ),
    (
        "GHSA-fvg8-f358-w2c8",
        (
            "@modelcontextprotocol/inspector >= 2.0.0, <= 2.14.0; <= 1.0.4; "
            "@modelcontextprotocol/inspector-server <= 1.0.4"
        ),
        "2.x: 2.15.0; 1.x: 1.0.5",
        "2026-11-12",
        "https://github.com/modelcontextprotocol/inspector/security/advisories/GHSA-fvg8-f358-w2c8",
    ),
    (
        "GHSA-5572-x678-xmv8",
        "@modelcontextprotocol/inspector >= 2.10.0, <= 2.14.0",
        "2.15.0",
        "2026-11-12",
        "https://github.com/modelcontextprotocol/inspector/security/advisories/GHSA-5572-x678-xmv8",
    ),
    (
        "GHSA-pp85-586h-2m95",
        "@modelcontextprotocol/inspector = 2.14.0",
        "2.15.0",
        "2026-11-12",
        "https://github.com/modelcontextprotocol/inspector/security/advisories/GHSA-pp85-586h-2m95",
    ),
    (
        "GHSA-v2gx-m79c-pvxj",
        (
            "@modelcontextprotocol/inspector >= 2.0.0, <= 2.16.0; <= 1.0.6; "
            "@modelcontextprotocol/inspector-server <= 1.0.6"
        ),
        "2.x: 2.17.0; 1.x: 1.0.7",
        "2026-11-27",
        "https://github.com/modelcontextprotocol/inspector/security/advisories/GHSA-v2gx-m79c-pvxj",
    ),
    (
        "GHSA-6whf-f7gm-x9cg",
        "github.com/modelcontextprotocol/registry >= 0.0.1, < 1.8.1",
        "1.8.1",
        "2026-11-27",
        "https://github.com/modelcontextprotocol/registry/security/advisories/GHSA-6whf-f7gm-x9cg",
    ),
    (
        "GHSA-wqm4-g6j3-7272",
        "mcp-publisher < 1.6.0",
        "1.6.0",
        "2026-11-27",
        "https://github.com/modelcontextprotocol/registry/security/advisories/GHSA-wqm4-g6j3-7272",
    ),
    (
        "GHSA-hmqx-f27x-7xgw",
        "github.com/modelcontextprotocol/registry >= 1.3.9, < 1.8.8",
        "1.8.8",
        "2026-11-27",
        "https://github.com/modelcontextprotocol/registry/security/advisories/GHSA-hmqx-f27x-7xgw",
    ),
    (
        "GHSA-h327-wjfh-fpwr",
        "github.com/modelcontextprotocol/registry >= 0.0.1, < 1.1.0",
        "1.1.0",
        "2026-11-27",
        "https://github.com/modelcontextprotocol/registry/security/advisories/GHSA-h327-wjfh-fpwr",
    ),
    (
        "GHSA-rxhc-fwc2-57jq",
        "github.com/modelcontextprotocol/registry >= 0.0.1, < 1.7.7",
        "1.7.7",
        "2026-11-27",
        "https://github.com/modelcontextprotocol/registry/security/advisories/GHSA-rxhc-fwc2-57jq",
    ),
    (
        "GHSA-v3gx-9qjq-qw99",
        "github.com/modelcontextprotocol/registry >= 0.0.1, < 1.8.20",
        "1.8.20",
        "2026-11-27",
        "https://github.com/modelcontextprotocol/registry/security/advisories/GHSA-v3gx-9qjq-qw99",
    ),
    (
        "GHSA-5wxh-cqfc-g442",
        "github.com/modelcontextprotocol/registry >= 0.0.1, < 1.8.19",
        "1.8.19",
        "2026-11-27",
        "https://github.com/modelcontextprotocol/registry/security/advisories/GHSA-5wxh-cqfc-g442",
    ),
    (
        "GHSA-63qw-32rh-g9jv",
        "github.com/modelcontextprotocol/registry >= 1.2.0, < 1.8.18",
        "1.8.18",
        "2026-11-27",
        "https://github.com/modelcontextprotocol/registry/security/advisories/GHSA-63qw-32rh-g9jv",
    ),
    (
        "GHSA-gghq-332h-wjmj",
        "github.com/modelcontextprotocol/registry >= 0.0.1, < 1.8.21",
        "1.8.21",
        "2026-11-27",
        "https://github.com/modelcontextprotocol/registry/security/advisories/GHSA-gghq-332h-wjmj",
    ),
    (
        "CVE-2026-120782",
        "VS Code < 1.145.3",
        "1.145.3",
        "2026-11-10",
        "https://github.com/microsoft/vscode/security/advisories/GHSA-w9fm-7vcm-cvq4",
    ),
    (
        "CVE-2026-120779",
        "VS Code < 1.145.3",
        "1.145.3",
        "2026-11-10",
        "https://github.com/microsoft/vscode/security/advisories/GHSA-66hq-jw93-462h",
    ),
    (
        "CVE-2026-119983",
        "VS Code < 1.145.3",
        "1.145.3",
        "2026-11-10",
        "https://github.com/microsoft/vscode/security/advisories/GHSA-4x35-6qr8-ww48",
    ),
    (
        "CVE-2026-114171",
        "VS Code < 1.145.3",
        "1.145.3",
        "2026-11-10",
        "https://github.com/microsoft/vscode/security/advisories/GHSA-crhv-2887-p3xr",
    ),
    (
        "GHSA-c9f9-cp8h-jcj5",
        "rmcp >= 0.2.0, < 3.9.0",
        "3.9.0",
        "2026-11-05",
        "https://github.com/modelcontextprotocol/rust-sdk/security/advisories/GHSA-c9f9-cp8h-jcj5",
    ),
    (
        "GHSA-f4rf-6ghj-mhr6",
        "mcp/sdk >= 0.8.0, <= 0.8.1",
        "0.9.0",
        "2026-11-10",
        "https://github.com/modelcontextprotocol/php-sdk/security/advisories/GHSA-f4rf-6ghj-mhr6",
    ),
    (
        "GHSA-78c8-3jhx-5mg7",
        "fastmcp >= 2.13.0, <= 4.2.3",
        "4.2.4",
        "2026-11-21",
        "https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-78c8-3jhx-5mg7",
    ),
    (
        "GHSA-j58f-3f5r-956h",
        "zed-industries/zed < 1.28.1",
        "1.28.1",
        "2026-11-27",
        "https://github.com/zed-industries/zed/security/advisories/GHSA-j58f-3f5r-956h",
    ),
    (
        "CVE-2026-83816",
        "codewhale (npm), codewhale-tui (crates.io) <= 0.8.67",
        "0.9.0",
        "2026-11-12",
        "https://github.com/codewhale-hq/Codewhale/security/advisories/GHSA-3mgh-93r5-r7jf",
    ),
    (
        "CVE-2026-83817",
        "codewhale (npm), codewhale-tui (crates.io) <= 0.8.67",
        "0.9.0",
        "2026-11-12",
        "https://github.com/codewhale-hq/Codewhale/security/advisories/GHSA-8hp3-xxrg-v9c8",
    ),
    (
        "CVE-2026-83953",
        "GitHub Copilot plugin for JetBrains IDEs >= 1.0.0, < 1.17.0-251",
        "1.17.0-251",
        "2026-11-10",
        "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-83953",
    ),
    (
        "CVE-2026-110930",
        (
            "Codex Desktop for Windows 26.820.60940 to 26.1002.52244; Store package "
            "26.820.7780.0 to 26.1002.7124.0 (inclusive)"
        ),
        "26.1007.21434 (Store package 26.1007.2314.0)",
        "2026-11-03",
        "https://openai.com/security/advisories/cve-2026-110930/",
    ),
]


@pytest.mark.parametrize("identifier,affected,fixed,disclosed,url", ADVISORIES)
def test_reviewed_advisory_record(
    identifier: str, affected: str, fixed: str, disclosed: str, url: str
) -> None:
    database = _yaml("data/threat-db.yaml")
    records = [item for item in database["cve_database"] if item["id"] == identifier]
    assert len(records) == 1, f"missing or duplicate reviewed record: {identifier}"
    record = records[0]
    assert record["affected"] == affected
    assert record["fixed_in"] == fixed
    assert record["source"] == url
    assert f"Reviewed {REVIEWED}" in record["notes"]
    assert "no executable AgentSec" in record["notes"]
    sources = _yaml("data/intelligence/sources.yaml")["sources"]
    events = _yaml("data/intelligence/events.yaml")["events"]
    matching = [
        item for item in events if item["id"] == "evt-2026-12-" + identifier.lower()
    ]
    assert len(matching) == 1
    event = matching[0]
    assert str(event["disclosed_date"]) == disclosed
    assert event["detector_coverage"]["status"] == "not_detected"
    assert event["detector_coverage"]["detector_ids"] == []
    assert any(s["url"] == url and s["id"] in event["source_ids"] for s in sources)


def _campaign(campaign_id: str) -> dict[str, Any]:
    matches = [
        item
        for item in _yaml("data/threat-db.yaml")["campaigns"]
        if item.get("campaign_id") == campaign_id
    ]
    assert len(matches) == 1, f"missing or duplicate campaign: {campaign_id}"
    return matches[0]


def _campaign_events(campaign_id: str) -> list[dict[str, Any]]:
    return [
        item
        for item in _yaml("data/intelligence/events.yaml")["events"]
        if campaign_id in item["related"]["campaign_ids"]
    ]


def test_trojanpony_is_a_separate_campaign_with_unprojected_hashes() -> None:
    campaign = _campaign("trojanpony-2026-07")
    assert "No reviewed source links" in campaign["lineage_note"]
    iocs = _yaml("data/threat-db.yaml")["iocs"]
    hashes = [
        item
        for item in iocs["malware_hashes"]
        if item.get("campaign_id") == "trojanpony-2026-07"
    ]
    assert len(hashes) == 11
    assert all(item["detector_projection"] == "none" for item in hashes)
    # The renamed Notepad++ updater and its gup.xml are legitimate files.
    assert not [
        item
        for item in iocs["malware_hashes"]
        if item["hash"].startswith(("eaac64c113", "92717951aa"))
    ]
    assert not [
        item for item in iocs["malicious_domains"] if "duckdns" in item["domain"]
    ]
    events = _campaign_events("trojanpony-2026-07")
    assert [item["detector_coverage"]["status"] for item in events] == ["not_detected"]


def test_setup_js_campaign_keeps_its_own_lineage_and_defanged_repositories() -> None:
    campaign = _campaign("agent-config-setup-js-2026-11")
    assert "No reviewed source links" in campaign["lineage_note"]
    iocs = _yaml("data/threat-db.yaml")["iocs"]
    repos = [
        item
        for item in iocs["github_repos"]
        if item.get("campaign_id") == "agent-config-setup-js-2026-11"
    ]
    assert len(repos) == 22
    assert all(item["repo"].startswith("hxxps://github[.]com/") for item in repos)
    assert all("not an accusation" in item["notes"] for item in repos)
    hashes = [
        item
        for item in iocs["malware_hashes"]
        if item.get("campaign_id") == "agent-config-setup-js-2026-11"
    ]
    assert len(hashes) == 13
    assert all(item["detector_projection"] == "none" for item in hashes)
    events = _campaign_events("agent-config-setup-js-2026-11")
    assert [item["detector_coverage"]["status"] for item in events] == ["not_detected"]


def test_mcp_doctor_is_not_reported_under_the_keyv_campaign(tmp_path: Path) -> None:
    (tmp_path / "package-lock.json").write_text(
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "node_modules/@guicai777/mcp-doctor": {"version": "1.0.1"},
                    "node_modules/mcp-doctor-near-miss": {"version": "1.0.1"},
                },
            }
        ),
        encoding="utf-8",
    )

    result = run_scan(
        tmp_path,
        [ShaiHuludDetector()],
        load_bundled_database(),
        DiscoveryLimits(max_file_bytes=100_000, max_files=10, max_diagnostics=10),
    )

    matches = [
        finding
        for finding in result.findings
        if finding.rule_id == "compromised-lockfile-version"
    ]
    # A versioned npm record would be reported with the Shai-Hulud Keyv campaign label.
    assert matches == []
    events = [
        item
        for item in _yaml("data/intelligence/events.yaml")["events"]
        if item["id"] == "evt-2026-11-mcp-doctor-npm-malware"
    ]
    assert events[0]["detector_coverage"]["status"] == "not_detected"
    assert "campaign" in events[0]["detector_coverage"]["notes"]


def _event(event_id: str) -> dict[str, Any]:
    matches = [
        item
        for item in _yaml("data/intelligence/events.yaml")["events"]
        if item["id"] == event_id
    ]
    assert len(matches) == 1, f"missing or duplicate event: {event_id}"
    return matches[0]


def test_convex_plugin_report_cites_the_plugin_repository_only() -> None:
    report = _event("evt-2026-10-convex-plugin-quickstart-report")
    fix = _event("evt-2026-11-convex-plugin-quickstart-remediation")
    assert report["detector_coverage"]["status"] == "not_detected"
    assert fix["event_type"] == "remediation"
    urls = {
        item["id"]: item["url"]
        for item in _yaml("data/intelligence/sources.yaml")["sources"]
    }
    for event in (report, fix):
        assert all(
            urls[source_id].startswith("https://github.com/convex/convex-backend-skill/")
            for source_id in event["source_ids"]
        )
        assert "marketplace" not in event["summary"].lower()
    database = _yaml("data/threat-db.yaml")
    assert not [
        item for item in database["malicious_skills"] if "convex" in item["name"].lower()
    ]
    assert not [
        item
        for item in database["iocs"]["malicious_domains"]
        if "convex" in item["domain"]
    ]


def test_settings_local_secret_exposure_claims_no_detector_coverage() -> None:
    event = _event("evt-2026-11-claude-settings-local-secret-exposure")
    assert event["detector_coverage"] == {
        "status": "not_detected",
        "detector_ids": [],
        "notes": event["detector_coverage"]["notes"],
    }
    assert "31,088" in event["summary"] and "5,343" in event["summary"]
    assert "at detection" in event["summary"]


def test_python_sdk_oauth_record_gains_its_cve_alias_without_a_second_row() -> None:
    database = _yaml("data/threat-db.yaml")
    rows = [
        item
        for item in database["cve_database"]
        if item["id"] in {"GHSA-qx49-fqc8-xw99", "CVE-2026-115563"}
    ]
    assert [item["id"] for item in rows] == ["GHSA-qx49-fqc8-xw99"]
    assert "CVE-2026-115563" in rows[0]["notes"]
    event = _event("evt-2026-12-mcp-python-sdk-cve-2026-115563-alias")
    assert event["related"]["cve_ids"] == ["CVE-2026-115563"]


def test_version_floors_rise_to_reviewed_fixes() -> None:
    floors = _yaml("data/threat-db.yaml")["minimum_safe_versions"]
    expected = {
        "mcp-server-git": "2026.11.27",
        "mcp-server-fetch": "2026.11.27",
        "@modelcontextprotocol/server-filesystem": "2.4.0",
        "@modelcontextprotocol/server-memory": "2.2.2",
        "@modelcontextprotocol/server-everything": "2.3.1",
        "@modelcontextprotocol/inspector-2": "2.17.0",
        "mcp-registry": "1.8.21",
        "mcp-publisher": "1.6.0",
        "vscode": "1.145.3",
        "rmcp": "3.9.0",
        "mcp-php-sdk": "0.9.0",
        "fastmcp-4": "4.2.4",
        "codewhale": "0.9.0",
        "github-copilot-jetbrains": "1.17.0-251",
        "codex-desktop-windows": "26.1007.21434",
    }
    assert {key: str(floors.get(key)) for key in expected} == expected


def test_public_artifacts_carry_no_new_ioc() -> None:
    iocs = _yaml("data/threat-db.yaml")["iocs"]
    new = {"trojanpony-2026-07", "agent-config-setup-js-2026-11"}
    forbidden = [
        item["hash"] for item in iocs["malware_hashes"] if item.get("campaign_id") in new
    ]
    forbidden += [
        item["repo"].removeprefix("hxxps://github[.]com/")
        for item in iocs["github_repos"]
        if item.get("campaign_id") in new
    ]
    forbidden += [
        "145.63.134",
        "192.162.199",
        "mopsikimilie",
        "mopsteam",
        "moooooooooooops",
        "promptreel",
        "fix-mcp-bridge",
        "guicai777",
        "basic-anteater",
    ]
    assert len(forbidden) == 55
    for path in (
        "exports/security-feed.v1.json",
        "docs/SECURITY-TIMELINE.md",
        "docs/SECURITY-INTELLIGENCE.md",
        "src/agentsec/resources/security-intelligence.json",
    ):
        text = (ROOT / path).read_text(encoding="utf-8")
        assert not [item for item in forbidden if item in text], path
