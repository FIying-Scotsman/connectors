import ipaddress
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

import stix2
from abuseipdb_client import AbuseIPDBClient, CheckResult, Report, category_name
from connector.note import CHECK_URL, build_note_content
from connector.settings import ConnectorSettings
from connector.stored_sightings import StoredSighting, read_stored_sightings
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
from pycti import OpenCTIApiClient, StixSightingRelationship

# STIX only allows an SDO as sighting_of_ref: pycti's convention is a placeholder
# indicator id, with the real (observable) target in x_opencti_sighting_of_ref.
SIGHTING_OF_PLACEHOLDER = "indicator--c1034564-a9fb-429b-a1c1-c80116cc8e1e"


@dataclass(frozen=True)
class CollectedData:
    """Check result, and the AbuseIPDB sightings already stored for the IP by location id."""

    check: CheckResult
    stored_sightings: dict[str, StoredSighting] = field(default_factory=dict)


class AbuseIPDBProcessor(BaseEnrichmentProcessor[ConnectorSettings]):
    """Enrich IPv4/IPv6 addresses with the AbuseIPDB check endpoint."""

    handled_entity_types = frozenset({"IPv4-Addr", "IPv6-Addr"})

    def post_init(self) -> None:
        """Clients and author, shared by every message.

        The OpenCTI client only reads the stored sightings; TLS verification follows
        OPENCTI_TLS_REJECT_UNAUTHORIZED, as for the connector helper.
        """
        self.client = AbuseIPDBClient(
            api_key=self.settings.abuseipdb.api_key.get_secret_value()
        )
        self.octi_api = OpenCTIApiClient(
            str(self.settings.opencti.url),
            self.settings.opencti.token.get_secret_value(),
            log_level=self.settings.connector.log_level,
            perform_health_check=False,
        )
        self.author = OrganizationAuthor(
            name="AbuseIPDB",
            description="Community IP abuse reporting database (abuseipdb.com).",
            reliability=Reliability.B,
        )

    def collect(self, message: EnrichmentMessage) -> CollectedData:
        """Verbose check of the IP over the configured report window, and its stored sightings.

        The stored sightings are only read when the check returns reports to sight.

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
        check = self.client.check(
            value, max_age_in_days=self.settings.abuseipdb.max_age_in_days
        )
        if check.is_whitelisted or not check.reports:
            return CollectedData(check=check)
        return CollectedData(
            check=check,
            stored_sightings=read_stored_sightings(
                self.octi_api, message.enrichment_entity.id, self.author.id
            ),
        )

    def transform(
        self, data: CollectedData, message: EnrichmentMessage
    ) -> list[BaseIdentifiedObject | Any]:
        """Enriched IP plus linked country, ISP, hostnames, sightings and note.

        Sightings are stix2 objects (see SIGHTING_OF_PLACEHOLDER); everything else is an SDK model.
        """
        stored_sightings, data = data.stored_sightings, data.check
        ip = Reference(id=message.stix_entity.id)
        objects: list[BaseIdentifiedObject | Any] = [
            self.author,
            self._enriched_ip(data, message),
        ]
        if not data.is_whitelisted and data.reports:
            objects += self._reporter_sightings(ip, data.reports, stored_sightings)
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

    def _reporter_sightings(
        self,
        ip: Reference,
        reports: list[Report],
        stored_sightings: dict[str, StoredSighting],
    ) -> list[Any]:
        """One sighting per reporter country, from its earliest to its latest report.

        Without a stored sighting, the count is the country's reports. With one, the
        sighting takes its id, so OpenCTI merges into it, and the count is the reports
        outside its first_seen/last_seen: OpenCTI adds them to the stored count, as
        the dates widen. With no report outside, the stored count is sent back
        unchanged, as OpenCTI then replaces the count. So re-enriching never counts
        a report twice, and the count keeps reports that are no longer returned.
        """
        countries: dict[str, tuple[str | None, list[datetime]]] = {}
        for report in reports:
            code = report.reporter_country_code
            if not code or not report.reported_at:
                continue
            name, dates = countries.setdefault(code, (report.reporter_country_name, []))
            dates.append(report.reported_at)

        objects: list[Any] = []
        for code, (name, dates) in countries.items():
            country = self._country(code, name)
            first, last = min(dates), max(dates)
            stored = stored_sightings.get(country.id)
            if stored is None:
                sighting_id = StixSightingRelationship.generate_id(
                    ip.id, country.id, first, last
                )
                count = len(dates)
            else:
                sighting_id = stored.id
                outside = [
                    d for d in dates if d < stored.first_seen or d > stored.last_seen
                ]
                count = len(outside) or stored.count
            objects.append(country)
            objects.append(
                stix2.Sighting(
                    id=sighting_id,
                    sighting_of_ref=SIGHTING_OF_PLACEHOLDER,
                    where_sighted_refs=[country.id],
                    count=count,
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
