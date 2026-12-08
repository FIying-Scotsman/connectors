from abuseipdb_client.models import CheckResult
from connectors_sdk import BaseClientApi

BASE_URL = "https://api.abuseipdb.com/api/v2"


class AbuseIPDBClient(BaseClientApi):
    """Client for the AbuseIPDB API v2 check endpoint.

    BaseClientApi adds the timeout, retries with backoff on 429/5xx, and maps HTTP
    errors to ApiClientError subclasses (401, 403, 404, 429, 5xx).
    """

    def __init__(self, api_key: str, timeout: int = 60) -> None:
        self._api_key = api_key
        super().__init__(BASE_URL, timeout=timeout)

    @property
    def session_headers(self) -> dict[str, str]:
        return {"Key": self._api_key, "Accept": "application/json"}

    def check(self, ip: str, max_age_in_days: int) -> CheckResult:
        """Return the verbose check result of an IP: details plus the reports of the last `max_age_in_days` days.

        Raises:
            ApiClientError: On HTTP errors (e.g. 401 invalid key, 422 invalid IP, 429 quota).
            pydantic.ValidationError: When the response has no valid `data` object.
        """
        response = self._get(
            "/check",
            params={
                "ipAddress": ip,
                "maxAgeInDays": max_age_in_days,
                "verbose": "true",
            },
        )
        return CheckResult.model_validate(response["data"])
