"""Reporter-country sightings already stored in OpenCTI for an IP.

OpenCTI merges an incoming sighting into the stored one (same id, or same IP and
country within its deduplication window): first_seen/last_seen are widened, and
`count` is added to the stored count when they widen, replacing it otherwise.
The processor reads the stored sightings to send a count that gives the right total.
"""

from dataclasses import dataclass
from datetime import datetime

from pycti import OpenCTIApiClient

SIGHTINGS_QUERY = """
query AbuseIPDBStoredSightings($id: StixRef) {
  stixSightingRelationships(fromId: $id, first: 500) {
    edges {
      node {
        standard_id
        first_seen
        last_seen
        attribute_count
        createdBy { standard_id }
        to { ... on StixCoreObject { standard_id } }
      }
    }
  }
}
"""


@dataclass(frozen=True)
class StoredSighting:
    id: str
    first_seen: datetime
    last_seen: datetime
    count: int


def _date(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def read_stored_sightings(
    api: OpenCTIApiClient, entity_id: str, author_id: str
) -> dict[str, StoredSighting]:
    """Sightings of the entity created by the author, keyed by the sighted location id.

    When a location has several (e.g. from enrichments further apart than the
    deduplication window), the one with the latest last_seen is kept.
    """
    data = api.query(SIGHTINGS_QUERY, {"id": entity_id})
    stored: dict[str, StoredSighting] = {}
    for edge in data["data"]["stixSightingRelationships"]["edges"]:
        node = edge["node"]
        location_id = (node.get("to") or {}).get("standard_id")
        if (node.get("createdBy") or {}).get("standard_id") != author_id:
            continue
        if not location_id or not node["first_seen"] or not node["last_seen"]:
            continue
        sighting = StoredSighting(
            id=node["standard_id"],
            first_seen=_date(node["first_seen"]),
            last_seen=_date(node["last_seen"]),
            count=node["attribute_count"],
        )
        current = stored.get(location_id)
        if current is None or sighting.last_seen > current.last_seen:
            stored[location_id] = sighting
    return stored
