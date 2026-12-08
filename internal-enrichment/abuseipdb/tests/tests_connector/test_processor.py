from unittest.mock import MagicMock

import pytest
from conftest import IP_ID, make_message, make_result
from connectors_sdk import DataNotFoundError
from pycti import Location


def stix(objects) -> list:
    """SDK models to stix2 objects; stix2 objects unchanged (as the SDK connector does)."""
    return [
        o.to_stix2_object() if hasattr(o, "to_stix2_object") else o for o in objects
    ]


def run(processor, result, message=None) -> list:
    return stix(processor.transform(result, message or make_message()))


def of_type(objects, stix_type) -> list:
    return [o for o in objects if o["type"] == stix_type]


def relationships(objects) -> set:
    return {
        (r["relationship_type"], r["source_ref"], r["target_ref"])
        for r in of_type(objects, "relationship")
    }


def test_collect_checks_the_ip_over_the_configured_window(processor):
    processor.client = MagicMock()

    processor.collect(make_message())

    processor.client.check.assert_called_once_with("1.2.3.4", max_age_in_days=365)


@pytest.mark.parametrize(
    "value",
    ["10.0.0.1", "192.168.1.1", "127.0.0.1", "100.64.0.1", "fe80::1", "fd00::1"],
)
def test_bogon_ip_raises_and_is_not_sent_to_abuseipdb(processor, value):
    processor.client = MagicMock()

    with pytest.raises(DataNotFoundError, match=r"private or reserved \(bogon\)"):
        processor.collect(make_message(value=value))
    processor.client.check.assert_not_called()


def test_enriched_ip_keeps_its_id_and_gets_score_labels_and_reference(processor):
    objects = run(processor, make_result())

    (ip,) = [o for o in objects if o["id"] == IP_ID]
    assert ip["x_opencti_score"] == 87
    assert ip["x_opencti_labels"] == [
        "Brute Force",
        "SSH",
        "Port Scan",
        "tor",
        "Data Center/Web Hosting/Transit",
    ]
    (reference,) = ip["x_opencti_external_references"]
    assert reference["source_name"] == "AbuseIPDB"
    assert reference["url"] == "https://www.abuseipdb.com/check/1.2.3.4"
    assert "3 reports from 2 distinct users" in reference["description"]


def test_ipv6_entity_is_enriched_as_ipv6(processor):
    message = make_message(
        ip_type="ipv6-addr", ip_id="ipv6-addr--0b2a5f0e-6b1d-5c3e-9a7f-4d2c1b0a9e8f"
    )
    objects = processor.transform(make_result(), message)

    assert type(objects[1]).__name__ == "IPV6Address"


def test_sightings_per_reporter_country_use_earliest_and_latest_report(processor):
    objects = run(processor, make_result())

    sightings = {s["where_sighted_refs"][0]: s for s in of_type(objects, "sighting")}
    assert len(sightings) == 2
    germany = sightings[Location.generate_id("DE", "Country")]
    assert germany["count"] == 2
    assert germany["first_seen"].isoformat().startswith("2026-12-01T10:00:00")
    assert germany["last_seen"].isoformat().startswith("2026-12-03T10:00:00")
    assert germany["x_opencti_sighting_of_ref"] == IP_ID
    assert germany["created_by_ref"] == processor.author.id


def test_ip_country_isp_and_hostnames_are_linked(processor):
    objects = run(processor, make_result())
    links = relationships(objects)

    china_id = Location.generate_id("CN", "Country")
    (china,) = [o for o in objects if o["id"] == china_id]
    # Same ID as the reporter-country locations, so existing countries are reused
    assert china["name"] == "CN"
    assert china["x_opencti_aliases"] == ["CN", "China"]
    assert ("located-at", IP_ID, china_id) in links

    (isp,) = [
        o for o in of_type(objects, "identity") if o["name"] == "Example Cloud Ltd"
    ]
    assert ("related-to", IP_ID, isp["id"]) in links

    domains = of_type(objects, "domain-name")
    assert [d["value"] for d in domains] == ["host.example.com"]
    assert ("resolves-to", domains[0]["id"], IP_ID) in links


def test_created_objects_are_authored_by_a_usually_reliable_abuseipdb(processor):
    objects = run(processor, make_result())

    (author,) = [o for o in objects if o["id"] == processor.author.id]
    assert author["name"] == "AbuseIPDB"
    assert author["x_opencti_reliability"] == "B - Usually reliable"
    for obj in of_type(objects, "relationship") + of_type(objects, "note"):
        assert obj["created_by_ref"] == author["id"]


def test_note_is_linked_to_the_ip(processor):
    (note,) = of_type(run(processor, make_result()), "note")

    assert note["object_refs"] == [IP_ID]
    assert note["note_types"] == ["external"]
    assert note["abstract"] == "AbuseIPDB report for 1.2.3.4"


def test_whitelisted_ip_gets_no_abuse_labels_or_sightings_but_keeps_its_country(
    processor,
):
    objects = run(
        processor, make_result(isWhitelisted=True, isTor=False, usageType=None)
    )

    (ip,) = [o for o in objects if o["id"] == IP_ID]
    assert ip["x_opencti_labels"] == ["whitelist"]
    assert ip["x_opencti_score"] == 87
    assert (
        ip["x_opencti_external_references"][0]["source_name"] == "AbuseIPDB (whitelist)"
    )
    assert of_type(objects, "sighting") == []
    assert (
        "located-at",
        IP_ID,
        Location.generate_id("CN", "Country"),
    ) in relationships(objects)


def test_unreported_ip_gets_no_score(processor):
    objects = run(processor, make_result(reports=[], isTor=False, usageType=None))

    (ip,) = [o for o in objects if o["id"] == IP_ID]
    assert "x_opencti_score" not in ip
    assert "x_opencti_labels" not in ip


def test_minimal_result_sends_author_ip_and_note_only(processor):
    from abuseipdb_client import CheckResult

    objects = run(processor, CheckResult.model_validate({}))

    assert sorted(o["type"] for o in objects) == ["identity", "ipv4-addr", "note"]


def test_re_enrichment_produces_the_same_ids(processor):
    first = run(processor, make_result())
    second = run(processor, make_result())

    assert [o["id"] for o in first] == [o["id"] for o in second]
