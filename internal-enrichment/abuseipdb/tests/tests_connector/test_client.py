from unittest.mock import MagicMock

import pytest
from abuseipdb_client import AbuseIPDBClient, CheckResult
from conftest import make_data
from connectors_sdk import ApiRateLimitError, ApiUnauthorizedError


def _response(status_code: int, json_body: dict | None = None) -> MagicMock:
    response = MagicMock()
    response.status_code = status_code
    response.ok = status_code < 400
    response.headers = {"Content-Type": "application/json"}
    response.json.return_value = json_body or {}
    response.text = "body"
    return response


@pytest.fixture
def client(monkeypatch) -> AbuseIPDBClient:
    client = AbuseIPDBClient(api_key="secret")
    monkeypatch.setattr(client, "_raw_request", MagicMock())
    return client


def test_client_authenticates_with_the_key_header():
    client = AbuseIPDBClient(api_key="secret")

    assert client.session_headers == {"Key": "secret", "Accept": "application/json"}


def test_check_queries_the_verbose_check_endpoint(client):
    client._raw_request.return_value = _response(200, {"data": make_data()})

    result = client.check("1.2.3.4", max_age_in_days=90)

    client._raw_request.assert_called_once_with(
        "GET",
        "/check",
        params={"ipAddress": "1.2.3.4", "maxAgeInDays": 90, "verbose": "true"},
    )
    assert isinstance(result, CheckResult)
    assert result.isp == "Example Cloud Ltd"
    assert result.reports[0].categories == [18, 22]


def test_unknown_and_missing_fields_are_tolerated(client):
    client._raw_request.return_value = _response(
        200, {"data": {"ipAddress": "1.2.3.4", "newField": 1}}
    )

    result = client.check("1.2.3.4", max_age_in_days=365)

    assert result.reports == []
    assert result.hostnames == []
    assert result.abuse_confidence_score == 0


@pytest.mark.parametrize(
    ("status", "error"), [(401, ApiUnauthorizedError), (429, ApiRateLimitError)]
)
def test_http_errors_raise_sdk_api_errors(client, status, error):
    client._raw_request.return_value = _response(status)

    with pytest.raises(error):
        client.check("1.2.3.4", max_age_in_days=365)


def test_requests_have_a_timeout():
    assert AbuseIPDBClient(api_key="secret")._timeout == 60
