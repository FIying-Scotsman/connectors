"""Markdown content of the AbuseIPDB note: the parts of a check result with no STIX home."""

from collections import Counter
from datetime import datetime

from abuseipdb_client import CheckResult, Report, category_name

CHECK_URL = "https://www.abuseipdb.com/check/"
# Most recent report comments quoted, and their maximum length
NOTE_COMMENTS = 10
COMMENT_MAX_LENGTH = 300


def _cell(value: object) -> str:
    """Table-safe text: single line, pipes escaped, N/A when empty."""
    if value is None or value == "" or value == []:
        return "N/A"
    if isinstance(value, bool):
        return "Yes" if value else "No"
    if isinstance(value, datetime):
        value = value.isoformat()
    return " ".join(str(value).split()).replace("|", "\\|")


def _counts(counter: Counter) -> str:
    return ", ".join(f"{key} ({count})" for key, count in counter.most_common())


def _reporter_country(report: Report) -> str | None:
    return report.reporter_country_name or report.reporter_country_code


def _comment(text: str) -> str:
    text = " ".join(text.split())
    if len(text) > COMMENT_MAX_LENGTH:
        text = text[: COMMENT_MAX_LENGTH - 1] + "…"
    return text


def build_note_content(result: CheckResult, max_age_in_days: int) -> str:
    """IP details, report totals and distributions, then the latest comments, as Markdown tables."""
    country = result.country_name or result.country_code
    if result.country_name and result.country_code:
        country = f"{result.country_name} ({result.country_code})"
    lines = [
        "### IP",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| IP address | {_cell(result.ip_address)} |",
        f"| Version | {_cell(result.ip_version and f'IPv{result.ip_version}')} |",
        f"| Public | {_cell(result.is_public)} |",
        f"| Whitelisted | {_cell(result.is_whitelisted)} |",
        f"| Abuse confidence score | {_cell(result.abuse_confidence_score)} |",
        f"| Country | {_cell(country)} |",
        f"| Usage type | {_cell(result.usage_type)} |",
        f"| ISP | {_cell(result.isp)} |",
        f"| Domain | {_cell(result.domain)} |",
        f"| Hostnames | {_cell(', '.join(result.hostnames))} |",
        f"| Tor exit node | {_cell(result.is_tor)} |",
        "",
        f"### Reports (last {max_age_in_days} days)",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| Total reports | {_cell(result.total_reports)} |",
        f"| Distinct reporters | {_cell(result.num_distinct_users)} |",
        f"| Last reported | {_cell(result.last_reported_at)} |",
    ]

    reports = result.reports
    if reports:
        categories: Counter = Counter(
            category_name(category) for r in reports for category in r.categories
        )
        countries: Counter = Counter(
            c for c in (_reporter_country(r) for r in reports) if c
        )
        dates = sorted(r.reported_at for r in reports if r.reported_at)
        lines += [
            f"| First report in window | {_cell(dates[0] if dates else None)} |",
            f"| Reports returned | {len(reports)} |",
            f"| Categories (returned reports) | {_cell(_counts(categories))} |",
            f"| Reporter countries (returned reports) | {_cell(_counts(countries))} |",
        ]

        if result.total_reports > len(reports):
            lines += [
                "",
                f"AbuseIPDB returned {len(reports)} of {result.total_reports} reports: "
                "the figures marked (returned reports) and the comments below come from those. "
                f"[Read all reports on AbuseIPDB]({CHECK_URL}{result.ip_address or ''}).",
            ]

        commented = [r for r in reports if r.comment and r.reported_at]
        recent = sorted(commented, key=lambda r: r.reported_at, reverse=True)
        recent = recent[:NOTE_COMMENTS]
        if recent:
            lines += [
                "",
                f"### Latest report comments ({len(recent)})",
                "",
                "| Reported at | Reporter country | Categories | Comment |",
                "| --- | --- | --- | --- |",
            ]
            for report in recent:
                report_categories = ", ".join(map(category_name, report.categories))
                lines.append(
                    f"| {_cell(report.reported_at)} | {_cell(_reporter_country(report))} "
                    f"| {_cell(report_categories)} | {_cell(_comment(report.comment))} |"
                )

    lines += ["", f"[View on AbuseIPDB]({CHECK_URL}{result.ip_address or ''})"]
    return "\n".join(lines)
