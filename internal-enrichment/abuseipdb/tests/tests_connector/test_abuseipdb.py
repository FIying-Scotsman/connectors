from unittest.mock import MagicMock, patch

import pytest
import requests
from pycti import STIX_EXT_OCTI_SCO, Location
from pydantic import SecretStr
from src.connector import ConnectorAbuseIPDB

IP_ID = "ipv4-addr--0b2a5f0e-6b1d-5c3e-9a7f-4d2c1b0a9e8f"
STIX_OBJECTS = [{"type": "ipv4-addr", "id": IP_ID, "value": "1.2.3.4"}]


@pytest.fixture
def helper():
    helper = MagicMock()
    helper.api.label.read_or_create_unchecked.return_value = {"value": "whitelist"}
    helper.stix2_create_bundle.side_effect = lambda objects: list(objects)
    return helper


@pytest.fixture
def connector(helper):
    config = MagicMock()
    config.abuseipdb.api_key = SecretStr("test-api-key")
    config.abuseipdb.max_tlp = "TLP:AMBER"
    return ConnectorAbuseIPDB(config, helper)


def make_message(playbook: bool, tlp: str = "TLP:CLEAR") -> dict:
    message = {
        "enrichment_entity": {
            "observable_value": "1.2.3.4",
            "objectMarking": [{"definition_type": "TLP", "definition": tlp}],
        },
        "stix_entity": dict(STIX_OBJECTS[0]),
        "stix_objects": [dict(STIX_OBJECTS[0])],
    }
    if not playbook:
        message["event_type"] = "create"
    return message


def test_api_error_is_raised(connector, helper):
    response = MagicMock()
    response.raise_for_status.side_effect = requests.HTTPError("429 Too Many Requests")

    with patch("src.connector.abuseipdb.requests.get", return_value=response):
        with pytest.raises(requests.HTTPError, match="429 Too Many Requests"):
            connector._process_message(make_message(playbook=False))

    helper.send_stix2_bundle.assert_not_called()


def test_tlp_error_is_raised(connector, helper):
    with patch("src.connector.abuseipdb.requests.get") as mock_get:
        with pytest.raises(ValueError, match="TLP of the observable is greater"):
            connector._process_message(make_message(playbook=False, tlp="TLP:RED"))

    mock_get.assert_not_called()
    helper.send_stix2_bundle.assert_not_called()


def test_playbook_gets_original_bundle_before_the_error(connector, helper):
    response = MagicMock()
    response.raise_for_status.side_effect = requests.HTTPError("500 Server Error")

    with patch("src.connector.abuseipdb.requests.get", return_value=response):
        with pytest.raises(requests.HTTPError, match="500 Server Error"):
            connector._process_message(make_message(playbook=True))

    helper.send_stix2_bundle.assert_called_once_with(STIX_OBJECTS)


def test_playbook_gets_original_bundle_when_tlp_is_refused(connector, helper):
    with pytest.raises(ValueError, match="TLP of the observable is greater"):
        connector._process_message(make_message(playbook=True, tlp="TLP:RED"))

    helper.send_stix2_bundle.assert_called_once_with(STIX_OBJECTS)


def test_successful_run_sends_one_bundle(connector, helper):
    response = MagicMock()
    response.json.return_value = {
        "data": {"isWhitelisted": False, "abuseConfidenceScore": 0, "reports": []}
    }

    with patch("src.connector.abuseipdb.requests.get", return_value=response):
        result = connector._process_message(make_message(playbook=True))

    assert result == "IP found in AbuseIPDB, knowledge attached."
    helper.send_stix2_bundle.assert_called_once()


def make_report(reported_at, code, name, categories, comment="scan"):
    return {
        "reportedAt": reported_at,
        "comment": comment,
        "categories": categories,
        "reporterId": 1,
        "reporterCountryCode": code,
        "reporterCountryName": name,
    }


def make_response(**overrides):
    data = {
        "ipAddress": "1.2.3.4",
        "isPublic": True,
        "ipVersion": 4,
        "isWhitelisted": False,
        "abuseConfidenceScore": 87,
        "countryCode": "CN",
        "countryName": "China",
        "usageType": "Data Center/Web Hosting/Transit",
        "isp": "Example Cloud Ltd",
        "domain": "example.com",
        "hostnames": ["host.example.com", "host.example.com"],
        "isTor": True,
        "totalReports": 3,
        "numDistinctUsers": 2,
        "lastReportedAt": "2026-12-03T10:00:00+00:00",
        # Out of order on purpose: first/last seen must not depend on it.
        "reports": [
            make_report("2026-12-01T10:00:00+00:00", "DE", "Germany", [18, 22]),
            make_report("2026-12-03T10:00:00+00:00", "DE", "Germany", [14]),
            make_report(
                "2026-11-20T10:00:00+00:00", "US", "United States", [18], "a | b"
            ),
        ],
    }
    data.update(overrides)
    response = MagicMock()
    response.json.return_value = {"data": data}
    return response


def enrich(connector, helper, response):
    message = make_message(playbook=False)
    with patch("src.connector.abuseipdb.requests.get", return_value=response):
        connector._process_message(message)
    objects = helper.send_stix2_bundle.call_args.args[0]
    extension = message["stix_entity"]["extensions"][STIX_EXT_OCTI_SCO]
    return objects, extension


def of_type(objects, stix_type):
    return [o for o in objects if o["type"] == stix_type]


def test_reported_ip_labels_score_and_reference(connector, helper):
    _, extension = enrich(connector, helper, make_response())

    assert extension["score"] == 87
    assert extension["labels"] == [
        "Brute Force",
        "SSH",
        "Port Scan",
        "tor",
        "Data Center/Web Hosting/Transit",
    ]
    reference = extension["external_references"][0]
    assert reference["source_name"] == "AbuseIPDB"
    assert reference["url"] == "https://www.abuseipdb.com/check/1.2.3.4"


def test_sightings_per_reporter_country_use_earliest_and_latest_report(
    connector, helper
):
    objects, _ = enrich(connector, helper, make_response())

    sightings = {s["where_sighted_refs"][0]: s for s in of_type(objects, "sighting")}
    names = {o["id"]: o["name"] for o in of_type(objects, "location")}
    germany = next(s for ref, s in sightings.items() if names[ref] == "DE")
    assert germany["count"] == 2
    assert germany["first_seen"].isoformat().startswith("2026-12-01T10:00:00")
    assert germany["last_seen"].isoformat().startswith("2026-12-03T10:00:00")
    assert germany["x_opencti_sighting_of_ref"] == IP_ID
    assert len(sightings) == 2


def test_ip_country_isp_and_hostnames_are_linked(connector, helper):
    objects, _ = enrich(connector, helper, make_response())

    relationships = {
        (r["relationship_type"], r["source_ref"], r["target_ref"])
        for r in of_type(objects, "relationship")
    }
    china = next(o for o in of_type(objects, "location") if o["name"] == "CN")
    # Same ID as the reporter-country locations, so existing countries are reused.
    assert china["id"] == Location.generate_id("CN", "Country")
    assert china["x_opencti_aliases"] == ["CN", "China"]
    assert ("located-at", IP_ID, china["id"]) in relationships

    isp = next(
        o for o in of_type(objects, "identity") if o["name"] == "Example Cloud Ltd"
    )
    assert ("related-to", IP_ID, isp["id"]) in relationships

    domains = of_type(objects, "domain-name")
    assert [d["value"] for d in domains] == ["host.example.com"]
    assert ("resolves-to", domains[0]["id"], IP_ID) in relationships


def test_note_summarises_reports_and_quotes_latest_comments(connector, helper):
    objects, _ = enrich(connector, helper, make_response())

    (note,) = of_type(objects, "note")
    assert note["object_refs"] == [IP_ID]
    assert note["created_by_ref"] == connector.identity.id
    content = note["content"]
    assert "| ISP | Example Cloud Ltd |" in content
    assert "| Domain | example.com |" in content
    assert "| Categories | Brute Force (2), SSH (1), Port Scan (1) |" in content
    assert "| Reporter countries | Germany (2), United States (1) |" in content
    assert "| First report in window | 2026-11-20T10:00:00+00:00 |" in content
    # Newest first; pipes in comments do not break the table.
    assert content.index("2026-12-03T10:00:00+00:00 | Germany") < content.index(
        "2026-11-20T10:00:00+00:00 | United States"
    )
    assert r"a \| b" in content


def test_note_quotes_at_most_ten_truncated_comments(connector, helper):
    reports = [
        make_report(
            f"2026-11-{day:02d}T00:00:00+00:00", "DE", "Germany", [18], "x" * 400
        )
        for day in range(1, 16)
    ]
    objects, _ = enrich(connector, helper, make_response(reports=reports))

    content = of_type(objects, "note")[0]["content"]
    assert "### Latest report comments (10)" in content
    assert "2026-11-15T00:00:00+00:00" in content
    assert "2026-11-05T00:00:00+00:00" not in content
    assert ("x" * 299 + "…") in content
    assert "x" * 300 not in content


def test_whitelisted_ip_gets_no_abuse_labels_or_sightings(connector, helper):
    objects, extension = enrich(
        connector,
        helper,
        make_response(isWhitelisted=True, isTor=False, usageType=None),
    )

    assert extension["labels"] == ["whitelist"]
    assert extension["external_references"][0]["source_name"] == "AbuseIPDB (whitelist)"
    assert of_type(objects, "sighting") == []
    assert len(of_type(objects, "note")) == 1
    located_at = [
        r
        for r in of_type(objects, "relationship")
        if r["relationship_type"] == "located-at"
    ]
    assert [r["target_ref"] for r in located_at] == [
        Location.generate_id("CN", "Country")
    ]


def test_re_enrichment_produces_the_same_ids(connector, helper):
    first, _ = enrich(connector, helper, make_response())
    second, _ = enrich(connector, helper, make_response())

    assert [o["id"] for o in first] == [o["id"] for o in second]


def test_author_identity_is_usually_reliable(connector):
    assert connector.identity["name"] == "AbuseIPDB"
    assert connector.identity["x_opencti_reliability"] == "B - Usually reliable"


def test_minimal_response_sends_identity_and_note_only(connector, helper):
    response = MagicMock()
    response.json.return_value = {
        "data": {"isWhitelisted": False, "abuseConfidenceScore": 0, "reports": []}
    }
    objects, extension = enrich(connector, helper, response)

    assert "score" not in extension
    assert sorted(o["type"] for o in objects[1:]) == ["identity", "note"]
