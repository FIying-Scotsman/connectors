from typing import Literal

from connectors_sdk import (
    BaseConfigModel,
    BaseConnectorSettings,
    BaseInternalEnrichmentConnectorConfig,
    DeprecatedField,
    ListFromString,
)
from pydantic import Field, SecretStr


class InternalEnrichmentConnectorConfig(BaseInternalEnrichmentConnectorConfig):
    """SDK connector options with this connector's defaults (unchanged from the pre-SDK version)."""

    id: str = Field(
        description="A unique UUIDv4 identifier for this connector instance.",
        default="abuseipdb--829f7f84-37d9-4c5a-a8f7-4d5cc60a4d6b",
    )
    name: str = Field(
        description="Name of the connector.",
        default="AbuseIPDB",
    )
    scope: ListFromString = Field(
        description="The scope defines the set of entity types that the enrichment connector is allowed to process.",
        default=["IPv4-Addr", "IPv6-Addr"],
    )
    auto: bool = Field(
        description="Enables or disables automatic enrichment of observables for OpenCTI.",
        default=True,
    )
    log_level: Literal["debug", "info", "warn", "warning", "error"] = Field(
        description="Determines the verbosity of the logs.",
        default="error",
    )


class AbuseIPDBConfig(BaseConfigModel):
    """AbuseIPDB options."""

    api_key: SecretStr = Field(
        description="API key used to authenticate requests to the AbuseIPDB service.",
    )
    max_age_in_days: int = Field(
        description="Only reports from the last N days are used (1-365).",
        default=365,
        ge=1,
        le=365,
    )
    max_tlp: str | None = DeprecatedField(
        deprecated="Use 'CONNECTOR_MAX_TLP' in the 'connector' section instead.",
        new_namespace="connector",
        new_namespaced_var="max_tlp",
        description="Traffic Light Protocol (TLP) level to apply on objects imported into OpenCTI.",
    )


class ConnectorSettings(BaseConnectorSettings):
    """Settings read from environment variables or config.yml (`<SECTION>_<FIELD>`, e.g. `ABUSEIPDB_API_KEY`)."""

    connector: InternalEnrichmentConnectorConfig = Field(
        default_factory=InternalEnrichmentConnectorConfig
    )
    abuseipdb: AbuseIPDBConfig = Field(default_factory=AbuseIPDBConfig)
