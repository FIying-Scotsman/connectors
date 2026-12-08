from datetime import datetime
from unittest.mock import MagicMock

import pytest
from conftest import (
    IP_ID,
    make_message,
    make_result,
    stored_sighting_node,
    stored_sightings_response,
)
from connector.processor import CollectedData
from connector.stored_sightings import StoredSighting
from connectors_sdk import DataNotFoundError
from pycti import Location


def stix(objects) -> list:
    """SDK models to stix2 objects; stix2 objects unchanged (as the SDK connector does)."""
    return [
        o.to_stix2_object() if hasattr(o, "to_stix2_object") else o for o in objects
    ]


def run(processor, result, message=None, stored=None) -> list:
    data = CollectedData(check=result, stored_sightings=stored or {})
    return stix(processor.transform(data, message or make_message()))


def of_type(objects, stix_type) -> list:
    return [o for o in objects if o["type"] == stix_type]


def relationships(objects) -> set:
    return {
        (r["relationship_type"], r["source_ref"], r["target_ref"])
        for r in of_type(objects, "relationship")
    }


DE_ID = Location.generate_id("DE", "Country")
STORED_ID = "sighting--00000000-0000-4000-8000-000000000001"


def test_collect_checks_the_ip_and_reads_its_stored_sightings(processor):
    processor.client = MagicMock()
    processor.client.check.return_value = make_result()
    processor.octi_api.query.return_value = stored_sightings_response(
        stored_sighting_node(
            DE_ID, "2026-12-01T10:00:00.000Z", "2026-12-02T10:00:00.000Z", 10
        )
    )

    data = processor.collect(make_message())

    processor.client.check.assert_called_once_with("1.2.3.4", max_age_in_days=365)
    assert processor.octi_api.query.call_args.args[1] == {"id": "opencti-id"}
    assert data.check == make_result()
    assert data.stored_sightings[DE_ID].count == 10


@pytest.mark.parametrize(
    "overrides",
    [{"reports": []}, {"isWhitelisted": True}],
    ids=["no reports", "whitelisted"],
)
def test_stored_sightings_are_not_read_when_nothing_is_sighted(processor, overrides):
    processor.client = MagicMock()
    processor.client.check.return_value = make_result(**overrides)

    assert processor.collect(make_message()).stored_sightings == {}
    processor.octi_api.query.assert_not_called()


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
    objects = processor.transform(CollectedData(check=make_result()), message)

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


def stored(first: str, last: str, count: int) -> dict[str, StoredSighting]:
    return {
        DE_ID: StoredSighting(
            id=STORED_ID,
            first_seen=datetime.fromisoformat(first),
            last_seen=datetime.fromisoformat(last),
            count=count,
        )
    }


def germany(objects) -> dict:
    (sighting,) = [
        s for s in of_type(objects, "sighting") if s["where_sighted_refs"] == [DE_ID]
    ]
    return sighting


def test_newer_reports_are_added_to_the_stored_sighting(processor):
    # Stored up to 2 Dec; the 3 Dec report is new: OpenCTI adds 1 to the stored 10
    objects = run(
        processor,
        make_result(),
        stored=stored("2026-12-01T10:00:00+00:00", "2026-12-02T10:00:00+00:00", 10),
    )

    sighting = germany(objects)
    assert sighting["id"] == STORED_ID
    assert sighting["count"] == 1
    assert sighting["last_seen"].isoformat().startswith("2026-12-03T10:00:00")


def test_older_reports_outside_the_stored_range_are_added_too(processor):
    objects = run(
        processor,
        make_result(),
        stored=stored("2026-12-02T10:00:00+00:00", "2026-12-03T10:00:00+00:00", 10),
    )

    assert germany(objects)["count"] == 1


def test_no_new_report_sends_the_stored_count_back(processor):
    # Same range: OpenCTI replaces the count, so the stored 10 is kept, not reset to 2
    objects = run(
        processor,
        make_result(),
        stored=stored("2026-12-01T10:00:00+00:00", "2026-12-03T10:00:00+00:00", 10),
    )

    sighting = germany(objects)
    assert sighting["id"] == STORED_ID
    assert sighting["count"] == 10


def test_countries_without_a_stored_sighting_send_their_report_count(processor):
    objects = run(
        processor,
        make_result(),
        stored=stored("2026-12-01T10:00:00+00:00", "2026-12-03T10:00:00+00:00", 10),
    )

    (us,) = [
        s
        for s in of_type(objects, "sighting")
        if s["where_sighted_refs"] == [Location.generate_id("US", "Country")]
    ]
    assert us["count"] == 1
    assert us["id"] != STORED_ID
