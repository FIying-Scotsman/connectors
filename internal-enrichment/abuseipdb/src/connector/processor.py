import ipaddress
from datetime import datetime
from typing import Any

import stix2
from abuseipdb_client import AbuseIPDBClient, CheckResult, Report, category_name
from connector.note import CHECK_URL, build_note_content
from connector.settings import ConnectorSettings
from connectors_sdk import (
    BaseEnrichmentProcessor,
    DataNotFoundError,
    EnrichmentMessage,
)
from connectors_sdk.models import (
    BaseIdentifiedObject,
    Country,
    DomainName,
    ExternalReference,
    IPV4Address,
    IPV6Address,
    Note,
    Organization,
    OrganizationAuthor,
    Reference,
    Relationship,
)
from connectors_sdk.models.enums import NoteType, Reliability
from pycti import StixSightingRelationship

# STIX only allows an SDO as sighting_of_ref: pycti's convention is a placeholder
# indicator id, with the real (observable) target in x_opencti_sighting_of_ref.
SIGHTING_OF_PLACEHOLDER = "indicator--c1034564-a9fb-429b-a1c1-c80116cc8e1e"


class AbuseIPDBProcessor(BaseEnrichmentProcessor[ConnectorSettings]):
    """Enrich IPv4/IPv6 addresses with the AbuseIPDB check endpoint."""

    handled_entity_types = frozenset({"IPv4-Addr", "IPv6-Addr"})

    def post_init(self) -> None:
        """Client and author, shared by every message."""
        self.client = AbuseIPDBClient(
            api_key=self.settings.abuseipdb.api_key.get_secret_value()
        )
        self.author = OrganizationAuthor(
            name="AbuseIPDB",
            description="Community IP abuse reporting database (abuseipdb.com).",
            reliability=Reliability.B,
        )

    def collect(self, message: EnrichmentMessage) -> CheckResult:
        """Verbose check of the IP over the configured report window.

        Raises:
            DataNotFoundError: The IP is private or reserved (bogon), not sent:
                AbuseIPDB has no reports for it and each check uses the daily quota.
        """
        value = message.stix_entity.value
        if not ipaddress.ip_address(value).is_global:
            raise DataNotFoundError(
                f"{value} is a private or reserved (bogon) IP address: "
                "invalid for an AbuseIPDB check"
            )
        return self.client.check(
            message.stix_entity.value,
            max_age_in_days=self.settings.abuseipdb.max_age_in_days,
        )

    def transform(
        self, data: CheckResult, message: EnrichmentMessage
    ) -> list[BaseIdentifiedObject | Any]:
        """Enriched IP plus linked country, ISP, hostnames, sightings and note.

        Sightings are stix2 objects (see SIGHTING_OF_PLACEHOLDER); everything else is an SDK model.
        """
        ip = Reference(id=message.stix_entity.id)
        objects: list[BaseIdentifiedObject | Any] = [
            self.author,
            self._enriched_ip(data, message),
        ]
        if not data.is_whitelisted and data.reports:
            objects += self._reporter_sightings(ip, data.reports)
        objects += self._ip_country(ip, data)
        objects += self._isp(ip, data)
        objects += self._hostnames(ip, data)
        objects.append(self._note(ip, data))
        self.logger.info(
            "IP enriched from AbuseIPDB",
            meta={
                **message.to_log_metadata(),
                "score": data.abuse_confidence_score,
                "reports": len(data.reports),
                "whitelisted": data.is_whitelisted,
            },
        )
        return objects

    def _enriched_ip(
        self, data: CheckResult, message: EnrichmentMessage
    ) -> IPV4Address | IPV6Address:
        """Same value as the entity (so same id): score, labels and check page reference.

        Whitelisted IPs keep only the whitelist label; the score is set only for
        whitelisted or reported IPs, as before.
        """
        labels: list[str] = []
        score = None
        url = CHECK_URL + message.stix_entity.value
        if data.is_whitelisted:
            score = data.abuse_confidence_score
            labels.append("whitelist")
            reference = ExternalReference(
                source_name="AbuseIPDB (whitelist)",
                url=url,
                description="This IP address is from within our whitelist.",
            )
        else:
            if data.reports:
                score = data.abuse_confidence_score
                for report in data.reports:
                    for category in report.categories:
                        name = category_name(category)
                        if name not in labels:
                            labels.append(name)
            reference = ExternalReference(
                source_name="AbuseIPDB",
                url=url,
                description=(
                    f"{data.total_reports} reports from {data.num_distinct_users} "
                    f"distinct users in the last {self.settings.abuseipdb.max_age_in_days} days."
                ),
            )
        if data.is_tor:
            labels.append("tor")
        if data.usage_type:
            labels.append(data.usage_type)

        model = IPV6Address if message.stix_entity.type == "ipv6-addr" else IPV4Address
        return model(
            value=message.stix_entity.value,
            score=score,
            labels=labels or None,
            external_references=[reference],
        )

    @staticmethod
    def _country(code: str, name: str | None) -> Country:
        """Keyed by ISO code, as before, so existing locations are reused; name kept as alias."""
        return Country(
            name=code,
            aliases=[code] + ([name] if name and name != code else []),
        )

    def _reporter_sightings(self, ip: Reference, reports: list[Report]) -> list[Any]:
        """One sighting per reporter country: report count, earliest and latest report."""
        countries: dict[str, dict[str, Any]] = {}
        for report in reports:
            code = report.reporter_country_code
            if not code or not report.reported_at:
                continue
            entry = countries.setdefault(
                code,
                {
                    "name": report.reporter_country_name,
                    "count": 0,
                    "first": report.reported_at,
                    "last": report.reported_at,
                },
            )
            entry["count"] += 1
            entry["first"] = min(entry["first"], report.reported_at)
            entry["last"] = max(entry["last"], report.reported_at)

        objects: list[Any] = []
        for code, entry in countries.items():
            country = self._country(code, entry["name"])
            first: datetime = entry["first"]
            last: datetime = entry["last"]
            objects.append(country)
            objects.append(
                stix2.Sighting(
                    id=StixSightingRelationship.generate_id(
                        ip.id, country.id, first, last
                    ),
                    sighting_of_ref=SIGHTING_OF_PLACEHOLDER,
                    where_sighted_refs=[country.id],
                    count=entry["count"],
                    first_seen=first,
                    last_seen=last,
                    created_by_ref=self.author.id,
                    custom_properties={"x_opencti_sighting_of_ref": ip.id},
                )
            )
        return objects

    def _ip_country(
        self, ip: Reference, data: CheckResult
    ) -> list[BaseIdentifiedObject]:
        """IP geolocation: observable located-at country."""
        if not data.country_code:
            return []
        country = self._country(data.country_code, data.country_name)
        return [
            country,
            Relationship(
                type="located-at", source=ip, target=country, author=self.author
            ),
        ]

    def _isp(self, ip: Reference, data: CheckResult) -> list[BaseIdentifiedObject]:
        """ISP as an organization, observable related-to it (the response has no ASN)."""
        if not data.isp:
            return []
        organization = Organization(name=data.isp, author=self.author)
        return [
            organization,
            Relationship(
                type="related-to", source=ip, target=organization, author=self.author
            ),
        ]

    def _hostnames(
        self, ip: Reference, data: CheckResult
    ) -> list[BaseIdentifiedObject]:
        """Reverse DNS hostnames: domain-name resolves-to observable."""
        objects: list[BaseIdentifiedObject] = []
        for hostname in dict.fromkeys(data.hostnames):
            domain = DomainName(value=hostname, author=self.author)
            objects += [
                domain,
                Relationship(
                    type="resolves-to", source=domain, target=ip, author=self.author
                ),
            ]
        return objects

    def _note(self, ip: Reference, data: CheckResult) -> Note:
        """Summary note; identified by its content, so an unchanged result maps to the same note."""
        return Note(
            abstract=f"AbuseIPDB report for {data.ip_address or ip.id}",
            content=build_note_content(data, self.settings.abuseipdb.max_age_in_days),
            objects=[ip],
            note_types=[NoteType.EXTERNAL],
            author=self.author,
        )
