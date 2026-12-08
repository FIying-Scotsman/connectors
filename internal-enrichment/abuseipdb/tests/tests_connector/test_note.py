from conftest import make_report, make_result
from connector.note import build_note_content


def test_note_summarises_the_ip_and_reports():
    content = build_note_content(make_result(), max_age_in_days=365)

    assert "| ISP | Example Cloud Ltd |" in content
    assert "| Domain | example.com |" in content
    assert "| Country | China (CN) |" in content
    assert "### Reports (last 365 days)" in content
    assert (
        "| Categories (returned reports) | Brute Force (2), SSH (1), Port Scan (1) |"
        in content
    )
    assert (
        "| Reporter countries (returned reports) | Germany (2), United States (1) |"
        in content
    )
    assert "| First report in window | 2026-11-20T10:00:00+00:00 |" in content
    assert content.endswith(
        "[View on AbuseIPDB](https://www.abuseipdb.com/check/1.2.3.4)"
    )


def test_comments_are_newest_first_and_pipes_escaped():
    content = build_note_content(make_result(), max_age_in_days=365)

    assert content.index("2026-12-03T10:00:00+00:00 | Germany") < content.index(
        "2026-11-20T10:00:00+00:00 | United States"
    )
    assert r"a \| b" in content


def test_at_most_ten_comments_cut_to_300_characters():
    reports = [
        make_report(
            f"2026-11-{day:02d}T00:00:00+00:00", "DE", "Germany", [18], "x" * 400
        )
        for day in range(1, 16)
    ]
    content = build_note_content(make_result(reports=reports), max_age_in_days=30)

    assert "### Latest report comments (10)" in content
    assert "2026-11-15T00:00:00+00:00" in content
    assert "2026-11-05T00:00:00+00:00" not in content
    assert ("x" * 299 + "…") in content
    assert "x" * 300 not in content


def test_no_reports_leaves_out_distributions_and_comments():
    content = build_note_content(make_result(reports=[]), max_age_in_days=365)

    assert "Categories" not in content
    assert "Latest report comments" not in content


def test_note_points_to_abuseipdb_when_not_all_reports_were_returned():
    content = build_note_content(make_result(totalReports=1073), max_age_in_days=365)

    assert (
        "AbuseIPDB returned 3 of 1073 reports: the figures marked (returned reports) "
        "and the comments below come from those. "
        "[Read all reports on AbuseIPDB](https://www.abuseipdb.com/check/1.2.3.4)."
    ) in content


def test_no_pointer_when_all_reports_were_returned():
    content = build_note_content(make_result(), max_age_in_days=365)

    assert "Read all reports" not in content
