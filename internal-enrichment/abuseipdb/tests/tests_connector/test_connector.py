import json
from unittest.mock import MagicMock, patch

import pytest
from abuseipdb_client import AbuseIPDBClient
from conftest import IP_ID, make_result
from connector import AbuseIPDBProcessor
from connectors_sdk import (
    ApiRateLimitError,
    DataNotFoundError,
    InternalEnrichmentConnector,
)
from pycti import OpenCTIConnectorHelper

PATCH_HELPER = "connectors_sdk.connectors.internal_enrichment.internal_enrichment_connector.OpenCTIConnectorHelper"


@pytest.fixture
def connector_and_helper(settings):
    helper = MagicMock()
    helper.playbook = None
    helper.check_max_tlp.side_effect = OpenCTIConnectorHelper.check_max_tlp
    helper.stix2_create_bundle.side_effect = OpenCTIConnectorHelper.stix2_create_bundle
    processor = AbuseIPDBProcessor()
    connector = InternalEnrichmentConnector(
        settings=settings, enrichment_processors=[processor]
    )
    with patch(PATCH_HELPER, return_value=helper):
        connector._init_dependencies()
    processor.client = MagicMock(spec=AbuseIPDBClient)
    processor.client.check.return_value = make_result()
    return connector, helper, processor


def message(
    tlp: str = "TLP:CLEAR", playbook: bool = False, value: str = "1.2.3.4"
) -> dict:
    entity = {"type": "ipv4-addr", "id": IP_ID, "value": value}
    data = {
        "entity_id": IP_ID,
        "entity_type": "IPv4-Addr",
        "enrichment_entity": {
            "id": "opencti-id",
            "entity_type": "IPv4-Addr",
            "objectMarking": [{"definition_type": "TLP", "definition": tlp}],
        },
        "stix_entity": entity,
        "stix_objects": [dict(entity)],
    }
    if not playbook:
        data["event_type"] = "INTERNAL_ENRICHMENT"
    return data


def test_one_bundle_is_sent_with_the_enriched_ip_and_new_objects(connector_and_helper):
    connector, helper, _ = connector_and_helper

    connector.callback(message())

    helper.send_stix2_bundle.assert_called_once()
    objects = json.loads(helper.send_stix2_bundle.call_args.args[0])["objects"]
    ips = [o for o in objects if o["id"] == IP_ID]
    assert len(ips) == 1
    assert ips[0]["x_opencti_score"] == 87
    assert {o["type"] for o in objects} == {
        "identity",
        "ipv4-addr",
        "location",
        "sighting",
        "relationship",
        "domain-name",
        "note",
    }


def test_entity_above_max_tlp_is_not_sent_to_abuseipdb(connector_and_helper):
    connector, _, processor = connector_and_helper

    connector.callback(message(tlp="TLP:RED"))

    processor.client.check.assert_not_called()


def test_api_error_is_not_swallowed(connector_and_helper):
    connector, helper, processor = connector_and_helper
    processor.client.check.side_effect = ApiRateLimitError("429", status_code=429)

    with pytest.raises(Exception):
        connector.callback(message())

    helper.send_stix2_bundle.assert_not_called()


def test_bogon_ip_puts_the_work_in_error_without_calling_abuseipdb(
    connector_and_helper,
):
    connector, helper, processor = connector_and_helper

    with pytest.raises(DataNotFoundError, match="10.0.0.1 is a private or reserved"):
        connector.callback(message(value="10.0.0.1"))

    processor.client.check.assert_not_called()
    helper.send_stix2_bundle.assert_not_called()
