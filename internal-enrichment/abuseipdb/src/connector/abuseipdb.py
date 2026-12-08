from collections import Counter
from copy import deepcopy
from typing import Dict, List, Optional

import requests
import stix2
from connectors_sdk import InternalEnrichmentConnector
from dateutil.parser import parse
from pycti import (
    STIX_EXT_OCTI_SCO,
    Identity,
    Location,
    Note,
    OpenCTIConnectorHelper,
    OpenCTIStix2,
    StixCoreRelationship,
    StixSightingRelationship,
)
from src.connector.models import ConfigLoader

CHECK_URL = "https://www.abuseipdb.com/check/"
# Most recent report comments quoted in the note, and their maximum length.
NOTE_COMMENTS = 10
COMMENT_MAX_LENGTH = 300


class ConnectorAbuseIPDB:
    def __init__(self, config: ConfigLoader, helper: OpenCTIConnectorHelper):
        # Instantiate the connector helper from config
        self.config = config
        self.helper = helper
        self.whitelist_label = self.helper.api.label.read_or_create_unchecked(
            value="whitelist", color="#4caf50"
        )
        if self.whitelist_label is None:
            raise ValueError(
                "The whitelist label could not be created. If your connector does not have the permission to create labels, please create it manually before launching"
            )
        self.identity = stix2.Identity(
            id=Identity.generate_id("AbuseIPDB", "organization"),
            name="AbuseIPDB",
            identity_class="organization",
            description="Community IP abuse reporting database (abuseipdb.com).",
            custom_properties={"x_opencti_reliability": "B - Usually reliable"},
        )

    @staticmethod
    def extract_abuse_ipdb_category(category_number):
        # Reference: https://www.abuseipdb.com/categories
        mapping = {
            "1": "DNS Compromise",
            "2": "DNS Poisoning",
            "3": "Fraud Orders",
            "4": "DDOS Attack",
            "5": "FTP Brute-Force",
            "6": "Ping of Death",
            "7": "Phishing",
            "8": "Fraud VOIP",
            "9": "Open Proxy",
            "10": "Web Spam",
            "11": "Email Spam",
            "12": "Blog Spam",
            "13": "VPN IP",
            "14": "Port Scan",
            "15": "Hacking",
            "16": "SQL Injection",
            "17": "Spoofing",
            "18": "Brute Force",
            "19": "Bad Web Bot",
            "20": "Exploited Host",
            "21": "Web App Attack",
            "22": "SSH",
            "23": "IoT Targeted",
        }
        return mapping.get(str(category_number), "unknown category")

    def _process_message(self, data: Dict) -> str:
        original_stix_objects = deepcopy(data["stix_objects"])
        try:
            self._enrich(data)
        except Exception:
            # A playbook waits for one bundle, even when the enrichment fails.
            # Then pycti gets the error and reports it to OpenCTI.
            if not data.get("event_type"):
                self.helper.send_stix2_bundle(
                    self.helper.stix2_create_bundle(original_stix_objects)
                )
            raise
        serialized_bundle = self.helper.stix2_create_bundle(data["stix_objects"])
        self.helper.send_stix2_bundle(serialized_bundle)
        return "IP found in AbuseIPDB, knowledge attached."

    def _enrich(self, data: Dict) -> None:
        opencti_entity = data["enrichment_entity"]

        # Extract TLP
        tlp_levels = [
            marking_definition["definition"]
            for marking_definition in opencti_entity.get("objectMarking", [])
            if marking_definition["definition_type"] == "TLP"
        ]

        if not InternalEnrichmentConnector.is_entity_tlp_allowed(
            tlp_levels, self.config.abuseipdb.max_tlp
        ):
            raise ValueError(
                "Do not send any data, TLP of the observable is greater than MAX TLP"
            )

        stix_objects = data["stix_objects"]
        stix_entity = data["stix_entity"]
        # Extract IP from entity data
        url = "https://api.abuseipdb.com/api/v2/check"
        headers = {
            "Accept": "application/json",
            "Content-Type": "application/x-www-form-urlencoded",
            "Key": "%s" % self.config.abuseipdb.api_key.get_secret_value(),
        }
        params = {
            "maxAgeInDays": 365,
            "verbose": "True",
            "ipAddress": stix_entity["value"],
        }
        r = requests.get(url, headers=headers, params=params)
        r.raise_for_status()
        data = r.json()
        data = data["data"]

        stix_objects.append(self.identity)
        reports = data.get("reports") or []

        if data.get("isWhitelisted"):
            OpenCTIStix2.put_attribute_in_extension(
                stix_entity, STIX_EXT_OCTI_SCO, "score", data["abuseConfidenceScore"]
            )
            self._add_reference(
                stix_entity,
                "AbuseIPDB (whitelist)",
                "This IP address is from within our whitelist.",
            )
            self._add_label(stix_entity, self.whitelist_label["value"])
        else:
            if reports:
                OpenCTIStix2.put_attribute_in_extension(
                    stix_entity,
                    STIX_EXT_OCTI_SCO,
                    "score",
                    data["abuseConfidenceScore"],
                )
                self._add_report_labels(stix_entity, reports)
                stix_objects.extend(self._reporter_sightings(stix_entity, reports))
            self._add_reference(
                stix_entity,
                "AbuseIPDB",
                f"{data.get('totalReports', 0)} reports from "
                f"{data.get('numDistinctUsers', 0)} distinct users in the last 365 days.",
            )

        if data.get("isTor"):
            self._add_label(stix_entity, "tor")
        if data.get("usageType"):
            self._add_label(stix_entity, data["usageType"])

        stix_objects.extend(self._ip_country(stix_entity, data))
        stix_objects.extend(self._isp(stix_entity, data))
        stix_objects.extend(self._hostnames(stix_entity, data))
        stix_objects.append(self._note(stix_entity, data))

    @staticmethod
    def _add_label(stix_entity: Dict, value: str) -> None:
        OpenCTIStix2.put_attribute_in_extension(
            stix_entity, STIX_EXT_OCTI_SCO, "labels", value, True
        )

    @staticmethod
    def _add_reference(stix_entity: Dict, source_name: str, description: str) -> None:
        OpenCTIStix2.put_attribute_in_extension(
            stix_entity,
            STIX_EXT_OCTI_SCO,
            "external_references",
            {
                "source_name": source_name,
                "url": CHECK_URL + stix_entity["value"],
                "description": description,
            },
            True,
        )

    def _add_report_labels(self, stix_entity: Dict, reports: List[Dict]) -> None:
        """One label per distinct category, in first-reported order."""
        seen = []
        for report in reports:
            for category in report.get("categories") or []:
                if category not in seen:
                    seen.append(category)
                    self._add_label(
                        stix_entity, self.extract_abuse_ipdb_category(category)
                    )

    @staticmethod
    def _country(code: str, name: Optional[str]) -> stix2.Location:
        """Country keyed by ISO code, as before, so existing locations are reused; name kept as alias."""
        aliases = [code] + ([name] if name and name != code else [])
        return stix2.Location(
            id=Location.generate_id(code, "Country"),
            name=code,
            country=code,
            custom_properties={
                "x_opencti_location_type": "Country",
                "x_opencti_aliases": aliases,
            },
        )

    def _relationship(
        self, relationship_type: str, source_ref: str, target_ref: str
    ) -> stix2.Relationship:
        return stix2.Relationship(
            id=StixCoreRelationship.generate_id(
                relationship_type, source_ref, target_ref
            ),
            relationship_type=relationship_type,
            source_ref=source_ref,
            target_ref=target_ref,
            created_by_ref=self.identity.id,
        )

    def _reporter_sightings(self, stix_entity: Dict, reports: List[Dict]) -> List:
        """One sighting per reporter country: report count, earliest and latest report."""
        countries: Dict[str, Dict] = {}
        for report in reports:
            code = report.get("reporterCountryCode")
            reported_at = report.get("reportedAt")
            if not code or not reported_at:
                continue
            reported_at = parse(reported_at)
            entry = countries.setdefault(
                code,
                {
                    "name": report.get("reporterCountryName"),
                    "count": 0,
                    "first": reported_at,
                    "last": reported_at,
                },
            )
            entry["count"] += 1
            entry["first"] = min(entry["first"], reported_at)
            entry["last"] = max(entry["last"], reported_at)

        objects = []
        for code, entry in countries.items():
            location = self._country(code, entry["name"])
            objects.append(location)
            objects.append(
                stix2.Sighting(
                    id=StixSightingRelationship.generate_id(
                        stix_entity["id"], location.id, entry["first"], entry["last"]
                    ),
                    where_sighted_refs=[location.id],
                    count=entry["count"],
                    first_seen=entry["first"],
                    last_seen=entry["last"],
                    created_by_ref=self.identity.id,
                    # As SDO are not supported in official STIX, we use a fake ID in ref
                    # Worker will use custom_properties instead
                    sighting_of_ref="indicator--c1034564-a9fb-429b-a1c1-c80116cc8e1e",  # Fake
                    custom_properties={"x_opencti_sighting_of_ref": stix_entity["id"]},
                )
            )
        return objects

    def _ip_country(self, stix_entity: Dict, data: Dict) -> List:
        """IP geolocation (IPinfo via AbuseIPDB): observable located-at country."""
        code = data.get("countryCode")
        if not code:
            return []
        location = self._country(code, data.get("countryName"))
        return [
            location,
            self._relationship("located-at", stix_entity["id"], location.id),
        ]

    def _isp(self, stix_entity: Dict, data: Dict) -> List:
        """ISP as an organization, observable related-to it (no ASN in /check)."""
        isp = data.get("isp")
        if not isp:
            return []
        organization = stix2.Identity(
            id=Identity.generate_id(isp, "organization"),
            name=isp,
            identity_class="organization",
            created_by_ref=self.identity.id,
        )
        return [
            organization,
            self._relationship("related-to", stix_entity["id"], organization.id),
        ]

    def _hostnames(self, stix_entity: Dict, data: Dict) -> List:
        """Reverse DNS hostnames: domain-name resolves-to observable."""
        objects = []
        for hostname in dict.fromkeys(data.get("hostnames") or []):
            domain = stix2.DomainName(
                value=hostname,
                custom_properties={"created_by_ref": self.identity.id},
            )
            objects.append(domain)
            objects.append(
                self._relationship("resolves-to", domain.id, stix_entity["id"])
            )
        return objects

    def _note(self, stix_entity: Dict, data: Dict) -> stix2.Note:
        """Note holding what has no STIX home: totals, distributions, report comments."""
        content = self.generate_markdown(data)
        abstract = f"AbuseIPDB report for {stix_entity['value']}"
        return stix2.Note(
            id=Note.generate_id(created=None, content=content, abstract=abstract),
            abstract=abstract,
            content=content,
            object_refs=[stix_entity["id"]],
            created_by_ref=self.identity.id,
            custom_properties={"note_types": ["external"]},
        )

    @staticmethod
    def _cell(value) -> str:
        """Table-safe text: single line, pipes escaped, N/A when empty."""
        if value is None or value == "" or value == []:
            return "N/A"
        if isinstance(value, bool):
            return "Yes" if value else "No"
        return " ".join(str(value).split()).replace("|", "\\|")

    def generate_markdown(self, data: Dict) -> str:
        cell = self._cell
        reports = data.get("reports") or []
        country = data.get("countryName") or data.get("countryCode")
        if data.get("countryName") and data.get("countryCode"):
            country = f"{data['countryName']} ({data['countryCode']})"
        version = f"IPv{data['ipVersion']}" if data.get("ipVersion") else None

        lines = [
            "### IP",
            "",
            "| Field | Value |",
            "| --- | --- |",
            f"| IP address | {cell(data.get('ipAddress'))} |",
            f"| Version | {cell(version)} |",
            f"| Public | {cell(data.get('isPublic'))} |",
            f"| Whitelisted | {cell(data.get('isWhitelisted'))} |",
            f"| Abuse confidence score | {cell(data.get('abuseConfidenceScore'))} |",
            f"| Country | {cell(country)} |",
            f"| Usage type | {cell(data.get('usageType'))} |",
            f"| ISP | {cell(data.get('isp'))} |",
            f"| Domain | {cell(data.get('domain'))} |",
            f"| Hostnames | {cell(', '.join(data.get('hostnames') or []))} |",
            f"| Tor exit node | {cell(data.get('isTor'))} |",
            "",
            "### Reports (last 365 days)",
            "",
            "| Field | Value |",
            "| --- | --- |",
            f"| Total reports | {cell(data.get('totalReports', 0))} |",
            f"| Distinct reporters | {cell(data.get('numDistinctUsers', 0))} |",
            f"| Last reported | {cell(data.get('lastReportedAt'))} |",
        ]

        if reports:
            categories: Counter = Counter()
            countries: Counter = Counter()
            for report in reports:
                for category in report.get("categories") or []:
                    categories[self.extract_abuse_ipdb_category(category)] += 1
                reporter = report.get("reporterCountryName") or report.get(
                    "reporterCountryCode"
                )
                if reporter:
                    countries[reporter] += 1
            dates = sorted(r["reportedAt"] for r in reports if r.get("reportedAt"))
            lines += [
                f"| First report in window | {cell(dates[0] if dates else None)} |",
                f"| Reports returned | {len(reports)} |",
                f"| Categories | {cell(', '.join(f'{k} ({v})' for k, v in categories.most_common()))} |",
                f"| Reporter countries | {cell(', '.join(f'{k} ({v})' for k, v in countries.most_common()))} |",
            ]

            recent = sorted(
                (r for r in reports if r.get("comment")),
                key=lambda r: r.get("reportedAt") or "",
                reverse=True,
            )[:NOTE_COMMENTS]
            if recent:
                lines += [
                    "",
                    f"### Latest report comments ({len(recent)})",
                    "",
                    "| Reported at | Reporter country | Categories | Comment |",
                    "| --- | --- | --- | --- |",
                ]
                for report in recent:
                    comment = " ".join(report["comment"].split())
                    if len(comment) > COMMENT_MAX_LENGTH:
                        comment = comment[: COMMENT_MAX_LENGTH - 1] + "…"
                    categories_text = ", ".join(
                        self.extract_abuse_ipdb_category(c)
                        for c in report.get("categories") or []
                    )
                    lines.append(
                        f"| {cell(report.get('reportedAt'))} "
                        f"| {cell(report.get('reporterCountryName') or report.get('reporterCountryCode'))} "
                        f"| {cell(categories_text)} | {cell(comment)} |"
                    )

        lines += ["", f"[View on AbuseIPDB]({CHECK_URL}{data.get('ipAddress', '')})"]
        return "\n".join(lines)

    # Start the main loop
    def run(self):
        self.helper.listen(message_callback=self._process_message)
