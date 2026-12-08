from unittest.mock import MagicMock

from conftest import stored_sighting_node, stored_sightings_response
from connector.stored_sightings import read_stored_sightings
from connectors_sdk.models import OrganizationAuthor
from pycti import Location

AUTHOR_ID = OrganizationAuthor(name="AbuseIPDB").id
DE_ID = Location.generate_id("DE", "Country")
FR_ID = Location.generate_id("FR", "Country")


def read(*nodes):
    api = MagicMock()
    api.query.return_value = stored_sightings_response(*nodes)
    return read_stored_sightings(api, "opencti-id", AUTHOR_ID)


def test_sightings_are_keyed_by_location_with_parsed_dates():
    stored = read(
        stored_sighting_node(
            DE_ID, "2026-11-13T07:44:12.000Z", "2026-12-06T08:29:07.000Z", 27
        )
    )

    sighting = stored[DE_ID]
    assert sighting.count == 27
    assert sighting.first_seen.isoformat() == "2026-11-13T07:44:12+00:00"
    assert sighting.last_seen.isoformat() == "2026-12-06T08:29:07+00:00"


def test_sightings_of_other_authors_are_ignored():
    stored = read(
        stored_sighting_node(
            DE_ID,
            "2026-11-13T00:00:00.000Z",
            "2026-12-06T00:00:00.000Z",
            3,
            author_id="identity--00000000-0000-4000-8000-000000000002",
        ),
        {
            **stored_sighting_node(
                FR_ID, "2026-11-13T00:00:00Z", "2026-12-06T00:00:00Z", 1
            ),
            "createdBy": None,
        },
    )

    assert stored == {}


def test_the_latest_of_several_sightings_of_a_location_is_kept():
    stored = read(
        stored_sighting_node(
            DE_ID,
            "2026-01-01T00:00:00Z",
            "2026-02-01T00:00:00Z",
            5,
            sighting_id="sighting--old",
        ),
        stored_sighting_node(
            DE_ID,
            "2026-11-01T00:00:00Z",
            "2026-12-01T00:00:00Z",
            7,
            sighting_id="sighting--new",
        ),
    )

    assert stored[DE_ID].id == "sighting--new"
