import os
import sys
from typing import Any
from unittest.mock import MagicMock

import pytest

# Import the connector packages the way main.py does (from src/)
sys.path.append(os.path.join(os.path.dirname(__file__), "..", "src"))

from abuseipdb_client import CheckResult  # noqa: E402
from connector import AbuseIPDBProcessor, ConnectorSettings  # noqa: E402
from connectors_sdk import EnrichmentMessage  # noqa: E402
from connectors_sdk.models import IPV4Address  # noqa: E402

# Deterministic id of 1.2.3.4, as OpenCTI sends it
IP_ID = IPV4Address(value="1.2.3.4").id

SETTINGS_DICT: dict[str, Any] = {
    "opencti": {"url": "http://localhost:8080", "token": "test-token"},
    "connector": {"id": "connector-id", "log_level": "error"},
    "abuseipdb": {"api_key": "test-api-key"},
}


class StubConnectorSettings(ConnectorSettings):
    @classmethod
    def _load_config_dict(cls, _, handler) -> dict[str, Any]:
        return handler(SETTINGS_DICT)


@pytest.fixture
def settings() -> ConnectorSettings:
    return StubConnectorSettings()


@pytest.fixture
def processor(settings) -> AbuseIPDBProcessor:
    processor = AbuseIPDBProcessor()
    processor.inject_dependencies(settings)
    processor.post_init()
    processor.octi_api = MagicMock()
    processor.octi_api.query.return_value = stored_sightings_response()
    return processor


def stored_sighting_node(
    location_id: str,
    first_seen: str,
    last_seen: str,
    count: int,
    author_id: str | None = None,
    sighting_id: str = "sighting--00000000-0000-4000-8000-000000000001",
) -> dict:
    """A stixSightingRelationships node as OpenCTI returns it; AbuseIPDB author by default."""
    from connectors_sdk.models import OrganizationAuthor

    return {
        "standard_id": sighting_id,
        "first_seen": first_seen,
        "last_seen": last_seen,
        "attribute_count": count,
        "createdBy": {
            "standard_id": author_id or OrganizationAuthor(name="AbuseIPDB").id
        },
        "to": {"standard_id": location_id},
    }


def stored_sightings_response(*nodes: dict) -> dict:
    return {
        "data": {"stixSightingRelationships": {"edges": [{"node": n} for n in nodes]}}
    }


def make_message(
    ip_type: str = "ipv4-addr", ip_id: str = IP_ID, value: str = "1.2.3.4"
) -> EnrichmentMessage:
    entity = {"type": ip_type, "id": ip_id, "value": value}
    return EnrichmentMessage.model_validate(
        {
            "enrichment_entity": {"id": "opencti-id", "entity_type": "IPv4-Addr"},
            "stix_entity": entity,
            "stix_objects": [dict(entity)],
            "from_playbook": False,
        }
    )


def make_report(reported_at, code, name, categories, comment="scan") -> dict:
    return {
        "reportedAt": reported_at,
        "comment": comment,
        "categories": categories,
        "reporterId": 1,
        "reporterCountryCode": code,
        "reporterCountryName": name,
    }


def make_data(**overrides) -> dict:
    """A verbose check `data` object; reports deliberately out of date order."""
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
        "reports": [
            make_report("2026-12-01T10:00:00+00:00", "DE", "Germany", [18, 22]),
            make_report("2026-12-03T10:00:00+00:00", "DE", "Germany", [14]),
            make_report(
                "2026-11-20T10:00:00+00:00", "US", "United States", [18], "a | b"
            ),
        ],
    }
    data.update(overrides)
    return data


def make_result(**overrides) -> CheckResult:
    return CheckResult.model_validate(make_data(**overrides))
