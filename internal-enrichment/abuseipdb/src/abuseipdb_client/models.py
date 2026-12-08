"""Models of the AbuseIPDB check endpoint response (https://docs.abuseipdb.com/#check-endpoint)."""

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

# https://www.abuseipdb.com/categories
CATEGORIES = {
    1: "DNS Compromise",
    2: "DNS Poisoning",
    3: "Fraud Orders",
    4: "DDOS Attack",
    5: "FTP Brute-Force",
    6: "Ping of Death",
    7: "Phishing",
    8: "Fraud VOIP",
    9: "Open Proxy",
    10: "Web Spam",
    11: "Email Spam",
    12: "Blog Spam",
    13: "VPN IP",
    14: "Port Scan",
    15: "Hacking",
    16: "SQL Injection",
    17: "Spoofing",
    18: "Brute Force",
    19: "Bad Web Bot",
    20: "Exploited Host",
    21: "Web App Attack",
    22: "SSH",
    23: "IoT Targeted",
}


def category_name(category: int) -> str:
    return CATEGORIES.get(category, "unknown category")


class _Model(BaseModel):
    # Unknown fields are ignored so that new API fields never break the connector
    model_config = ConfigDict(extra="ignore", populate_by_name=True, frozen=True)


class Report(_Model):
    """One abuse report (verbose responses only)."""

    reported_at: AwareDatetime | None = Field(default=None, alias="reportedAt")
    comment: str | None = None
    categories: list[int] = Field(default_factory=list)
    reporter_id: int | None = Field(default=None, alias="reporterId")
    reporter_country_code: str | None = Field(default=None, alias="reporterCountryCode")
    reporter_country_name: str | None = Field(default=None, alias="reporterCountryName")


class CheckResult(_Model):
    """The `data` object of a check response.

    Geolocation, usage type, ISP and domain come from IPinfo. The response holds no ASN.
    """

    ip_address: str | None = Field(default=None, alias="ipAddress")
    is_public: bool | None = Field(default=None, alias="isPublic")
    ip_version: int | None = Field(default=None, alias="ipVersion")
    # None when AbuseIPDB did not run a whitelist lookup
    is_whitelisted: bool | None = Field(default=None, alias="isWhitelisted")
    abuse_confidence_score: int = Field(default=0, alias="abuseConfidenceScore")
    country_code: str | None = Field(default=None, alias="countryCode")
    country_name: str | None = Field(default=None, alias="countryName")
    usage_type: str | None = Field(default=None, alias="usageType")
    isp: str | None = None
    domain: str | None = None
    hostnames: list[str] = Field(default_factory=list)
    is_tor: bool | None = Field(default=None, alias="isTor")
    total_reports: int = Field(default=0, alias="totalReports")
    num_distinct_users: int = Field(default=0, alias="numDistinctUsers")
    last_reported_at: AwareDatetime | None = Field(default=None, alias="lastReportedAt")
    # At most 10,000 reports, within maxAgeInDays
    reports: list[Report] = Field(default_factory=list)
