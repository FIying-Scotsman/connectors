from typing import Any

import pytest
from conftest import StubConnectorSettings
from connector import ConnectorSettings
from connectors_sdk import ConfigValidationError


def test_valid_settings_load():
    settings = StubConnectorSettings()

    assert settings.opencti.url.host == "localhost"
    assert settings.connector.id == "connector-id"
    assert settings.abuseipdb.api_key.get_secret_value() == "test-api-key"


def settings_from(config: dict[str, Any]) -> ConnectorSettings:
    class Stub(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(config)

    return Stub()


BASE = {
    "opencti": {"url": "http://localhost:8080", "token": "token"},
    "abuseipdb": {"api_key": "key"},
}


def test_defaults_are_unchanged_from_the_pre_sdk_connector():
    settings = settings_from(BASE)

    assert settings.connector.id == "abuseipdb--829f7f84-37d9-4c5a-a8f7-4d5cc60a4d6b"
    assert settings.connector.name == "AbuseIPDB"
    assert settings.connector.scope == ["IPv4-Addr", "IPv6-Addr"]
    assert settings.connector.auto is True
    assert settings.connector.log_level == "error"
    assert settings.connector.max_tlp == "amber"
    assert settings.abuseipdb.max_age_in_days == 365
    assert settings.abuseipdb.api_key.get_secret_value() == "key"


def test_deprecated_abuseipdb_max_tlp_moves_to_connector_max_tlp():
    settings = settings_from(
        {**BASE, "abuseipdb": {"api_key": "key", "max_tlp": "TLP:GREEN"}}
    )

    assert settings.connector.max_tlp == "green"


@pytest.mark.parametrize("days", [0, 366])
def test_max_age_in_days_outside_1_365_is_rejected(days):
    with pytest.raises(ConfigValidationError):
        settings_from(
            {**BASE, "abuseipdb": {"api_key": "key", "max_age_in_days": days}}
        )


def test_api_key_is_required():
    with pytest.raises(ConfigValidationError):
        settings_from({**BASE, "abuseipdb": {}})
