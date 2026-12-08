# OpenCTI AbuseIPDB Connector

| Status | Date | Comment |
|--------|------|---------|
| Filigran Verified | -    | -       |
| Error Observability | 2026-12-01 | Partial |

The AbuseIPDB connector enriches IP address observables in OpenCTI with abuse reports, confidence scores, and category labels from AbuseIPDB's community-driven database.

## Table of Contents

- [OpenCTI AbuseIPDB Connector](#opencti-abuseipdb-connector)
  - [Table of Contents](#table-of-contents)
  - [Introduction](#introduction)
  - [Installation](#installation)
    - [Requirements](#requirements)
  - [Configuration variables](#configuration-variables)
    - [OpenCTI environment variables](#opencti-environment-variables)
    - [Base connector environment variables](#base-connector-environment-variables)
    - [Connector extra parameters environment variables](#connector-extra-parameters-environment-variables)
  - [Deployment](#deployment)
    - [Docker Deployment](#docker-deployment)
    - [Manual Deployment](#manual-deployment)
  - [Usage](#usage)
  - [Behavior](#behavior)
  - [Debugging](#debugging)
  - [Additional information](#additional-information)

## Introduction

AbuseIPDB is a robust platform that collects and shares data on malicious IP addresses reported by users around the world. It serves as a valuable tool for cybersecurity teams looking to identify and block IP addresses associated with abusive activities, such as spam, hacking attempts, and other malicious acts. By providing a community-driven database, AbuseIPDB helps organizations strengthen their defenses against network-based threats.

The integration of AbuseIPDB with OpenCTI allows for the seamless enrichment of IP address observables with real-time context on potentially harmful IPs. This enrichment provides abuse confidence scores, category, Tor and usage type labels, the IP's country, ISP and reverse DNS hostnames, geographic sighting information and a summary note of the reports, enabling security teams to implement more effective blocking and monitoring strategies.

## Installation

### Requirements

- OpenCTI Platform >= 6.5.1
- AbuseIPDB API key (registration at [abuseipdb.com](https://www.abuseipdb.com))

## Configuration variables

There are a number of configuration options, which are set either in `docker-compose.yml` (for Docker) or in `config.yml` (for manual deployment).

### OpenCTI environment variables

| Parameter     | config.yml | Docker environment variable | Mandatory | Description                                          |
|---------------|------------|-----------------------------|-----------|------------------------------------------------------|
| OpenCTI URL   | url        | `OPENCTI_URL`               | Yes       | The URL of the OpenCTI platform.                     |
| OpenCTI Token | token      | `OPENCTI_TOKEN`             | Yes       | The default admin token set in the OpenCTI platform. |

### Base connector environment variables

| Parameter       | config.yml | Docker environment variable | Default             | Mandatory | Description                                                                                         |
|-----------------|------------|-----------------------------|---------------------|-----------|-----------------------------------------------------------------------------------------------------|
| Connector ID    | id         | `CONNECTOR_ID`              | `abuseipdb--829f7f84-37d9-4c5a-a8f7-4d5cc60a4d6b` | No | A unique identifier for this connector instance. Keep the same value across restarts and upgrades. |
| Connector Name  | name       | `CONNECTOR_NAME`            | AbuseIPDB           | No        | Name of the connector.                                                                              |
| Connector Scope | scope      | `CONNECTOR_SCOPE`           | IPv4-Addr,IPv6-Addr | No        | The scope of observables the connector will enrich.                                                 |
| Connector Type  | type       | `CONNECTOR_TYPE`            | INTERNAL_ENRICHMENT | No        | Should always be `INTERNAL_ENRICHMENT` for this connector.                                          |
| Log Level       | log_level  | `CONNECTOR_LOG_LEVEL`       | error               | No        | Determines the verbosity of the logs: `debug`, `info`, `warn`, or `error`.                          |
| Auto Mode       | auto       | `CONNECTOR_AUTO`            | true                | No        | Enables or disables automatic enrichment of observables.                                            |
| Max TLP         | max_tlp    | `CONNECTOR_MAX_TLP`         | amber               | No        | Highest TLP of the observables to enrich (`clear`, `white`, `green`, `amber`, `amber+strict`, `red`; `TLP:AMBER` style also accepted). Observables with a higher TLP are never sent to AbuseIPDB. |

### Connector extra parameters environment variables

| Parameter   | config.yml                | Docker environment variable  | Default | Mandatory | Description                                                                 |
|-------------|---------------------------|------------------------------|---------|-----------|-----------------------------------------------------------------------------|
| API Key     | abuseipdb.api_key         | `ABUSEIPDB_API_KEY`          |         | Yes       | API key used to authenticate requests to the AbuseIPDB service.             |
| Report age  | abuseipdb.max_age_in_days | `ABUSEIPDB_MAX_AGE_IN_DAYS`  | 365     | No        | Only reports from the last N days are used (1-365).                          |
| Max TLP     | abuseipdb.max_tlp         | `ABUSEIPDB_MAX_TLP`          |         | No        | **Deprecated**: use `CONNECTOR_MAX_TLP`. Still read, and moved to `CONNECTOR_MAX_TLP` with a warning. |

## Deployment

### Docker Deployment

Build the Docker image:

```bash
docker build -t opencti/connector-abuseipdb:latest .
```

Configure the connector in `docker-compose.yml`:

```yaml
  connector-abuseipdb:
    image: opencti/connector-abuseipdb:latest
    environment:
      - OPENCTI_URL=http://localhost
      - OPENCTI_TOKEN=ChangeMe
      - CONNECTOR_ID=ChangeMe_UUID4
      - CONNECTOR_NAME=AbuseIPDB
      - CONNECTOR_SCOPE=IPv4-Addr,IPv6-Addr
      - CONNECTOR_TYPE=INTERNAL_ENRICHMENT
      - CONNECTOR_LOG_LEVEL=error
      - CONNECTOR_AUTO=true
      - CONNECTOR_MAX_TLP=amber
      - ABUSEIPDB_API_KEY=ChangeMe
      - ABUSEIPDB_MAX_AGE_IN_DAYS=365
    restart: always
```

Start the connector:

```bash
docker compose up -d
```

### Manual Deployment

1. Copy `config.yml.sample` to `config.yml` in the connector directory and fill it in (`src/config.yml` is still read; a `.env` file must be in the connector directory).

2. Install dependencies:

```bash
pip3 install -r src/requirements.txt
```

3. Start the connector from the `src` directory:

```bash
cd src
python3 main.py
```

## Usage

The connector enriches IP address observables either automatically (when `CONNECTOR_AUTO=true`) or manually via:

**Observations → Observables**

Select an IPv4 or IPv6 address observable, then click the enrichment button and choose AbuseIPDB.

## Behavior

The connector queries the AbuseIPDB API to retrieve abuse reports for IP addresses and enriches the observable with the results.

### Data Flow

```mermaid
graph LR
    subgraph OpenCTI Input
        IPObs[IPv4-Addr / IPv6-Addr Observable]
    end

    subgraph AbuseIPDB API
        API[Check Endpoint]
    end

    subgraph OpenCTI Output
        EnrichedIP[Enriched IP Observable]
        Labels[Labels]
        IPCountry[Country of the IP]
        ISP[ISP Organization]
        Hostnames[Hostname Domain-Names]
        Reporters[Reporter Countries]
        Sightings[Sightings]
        Note[AbuseIPDB Note]
    end

    IPObs --> API
    API --> EnrichedIP
    EnrichedIP --> Labels
    EnrichedIP -- located-at --> IPCountry
    EnrichedIP -- related-to --> ISP
    Hostnames -- resolves-to --> EnrichedIP
    EnrichedIP --> Sightings
    Sightings --> Reporters
    Note --> EnrichedIP
```

### Enrichment Mapping

| AbuseIPDB Data | OpenCTI Entity/Property | Description |
|---|---|---|
| abuseConfidenceScore | Observable score | Set when the IP has reports or is whitelisted |
| isWhitelisted | Label `whitelist` | Whitelisted IPs get no category labels or sightings |
| reports[].categories | Labels | One label per distinct abuse category (e.g. `Brute Force`, `Port Scan`) |
| isTor | Label `tor` | Tor exit node |
| usageType | Label | e.g. `Data Center/Web Hosting/Transit`, `Fixed Line ISP` |
| countryCode, countryName | Location (Country), `located-at` | Geolocation of the IP itself. Countries are keyed by ISO code (same ID as the reporter-country locations); the country name is added as an alias |
| isp | Organization, `related-to` | The ISP. AbuseIPDB returns no ASN, so no Autonomous System is created |
| hostnames | Domain-Name, `resolves-to` | Reverse DNS hostnames of the IP |
| reports[].reporterCountryCode, reporterCountryName | Location (Country), Sighting | One sighting per reporter country with report count and earliest/latest report; re-enrichments add only the new reports to it |
| totalReports, numDistinctUsers | External reference | Description of the AbuseIPDB check page link |
| Full response | Note | Summary table, category and reporter-country counts, and the 10 latest report comments |

All created objects are attributed to an `AbuseIPDB` organization identity (`created_by_ref`, reliability `B - Usually reliable`).

### Abuse Categories

The connector maps AbuseIPDB category codes to human-readable labels:

| Code | Category          | Code | Category          |
|------|-------------------|------|-------------------|
| 1    | DNS Compromise    | 2    | DNS Poisoning     |
| 3    | Fraud Orders      | 14   | Port Scan         |
| 4    | DDOS Attack       | 15   | Hacking           |
| 5    | FTP Brute-Force   | 16   | SQL Injection     |
| 6    | Ping of Death     | 17   | Spoofing          |
| 7    | Phishing          | 18   | Brute Force       |
| 8    | Fraud VOIP        | 19   | Bad Web Bot       |
| 9    | Open Proxy        | 20   | Exploited Host    |
| 10   | Web Spam          | 21   | Web App Attack    |
| 11   | Email Spam        | 22   | SSH               |
| 12   | Blog Spam         | 23   | IoT Targeted      |
| 13   | VPN IP            |      |                   |

### Processing Details

1. **TLP Check**: Validates observable TLP against `max_tlp` setting; skips if TLP exceeds maximum
2. **Bogon Check**: Private, loopback, link-local, shared (CGNAT) and other reserved (bogon) addresses are not sent to AbuseIPDB: the connector raises a `data.not_found` error saying the IP is invalid, as AbuseIPDB has no reports for them and each check uses the daily quota
3. **API Query**: Queries the AbuseIPDB check endpoint (verbose) for reports in the last `ABUSEIPDB_MAX_AGE_IN_DAYS` days (default 365), with a 60 second timeout and retries on rate limits and server errors
4. **Whitelist Check**: If IP is whitelisted, sets the score and adds the `whitelist` label and a whitelist external reference
5. **Report Processing**: If not whitelisted and reports exist:
   - Sets abuse confidence score
   - Adds category labels for each unique abuse type
   - Aggregates reports by reporter country (count, earliest and latest report, independent of report order)
   - Reads the IP's AbuseIPDB sightings already stored in OpenCTI, then creates Country Location entities and Sighting relationships to them: a country already sighted gets the stored sighting's id and, as count, the reports outside its first/last seen (OpenCTI adds them) or, with none, the stored count (OpenCTI keeps it)
6. **Context**: For every IP, adds `tor` and usage type labels, the IP's own country (`located-at`), the ISP (`related-to`), reverse DNS hostnames (`resolves-to`) and a Note summarising the response

### Generated STIX Objects

| STIX Object Type | Description |
|---|---|
| IPv4-Addr/IPv6-Addr (updated) | Original observable enriched with score, labels and external reference |
| Identity (Organization) | `AbuseIPDB` (author of all created objects) and the ISP of the IP |
| Location (Country) | Country of the IP and countries the abuse reports came from |
| Domain-Name | Reverse DNS hostnames of the IP |
| Relationship | `located-at` (IP → country), `related-to` (IP → ISP), `resolves-to` (hostname → IP) |
| Sighting | Links the IP to each reporter country with report count and first/last seen, updated by later enrichments |
| Note | Markdown summary: IP details, report totals, category and reporter-country counts, latest comments |

## Debugging

Enable verbose logging by setting:

```env
CONNECTOR_LOG_LEVEL=debug
```

Log output includes:
- API request/response details
- Report processing progress
- STIX bundle creation and sending status

## Additional information

- **API Rate Limits**: AbuseIPDB has rate limits based on subscription tier; free accounts have limited daily queries
- **Report Age**: The connector retrieves reports from the last `ABUSEIPDB_MAX_AGE_IN_DAYS` days (default 365, the API maximum)
- **External Reference**: A link to the AbuseIPDB check page is added to every enriched IP
- **Note**: Report comments are free text written by AbuseIPDB users; the note quotes the 10 most recent, each cut to 300 characters. A note is identified by its content, so a re-enrichment that returns new reports adds a new note
- **Returned reports**: `totalReports` counts every report in the window, but the verbose response holds only a subset of them (e.g. 100 of 1,073 for a busy IP, depending on the AbuseIPDB plan). Category labels, sightings (first/last seen and the reports they add) and the note's category and reporter-country counts are built from the returned reports. When reports are missing, the note says how many were returned and links to the AbuseIPDB page that lists them all
- **Sighting counts**: when a sighting's first/last seen widen on upsert, OpenCTI adds the incoming count to the stored one; otherwise it replaces it. Sending a country's full report count on every enrichment would count the same reports again, so the connector reads its stored sightings (one GraphQL query per enrichment with reports, with the connector's OpenCTI token) and sends only the reports outside the stored range. A sighting's count is therefore the reports seen across enrichments, including reports no longer returned. Sightings inflated by earlier connector versions keep their count
- **No ASN**: AbuseIPDB's check endpoint returns no ASN; pair with an ASN-capable enrichment (e.g. IPinfo, Shodan, GreyNoise) for Autonomous System objects
- **Automatic Enrichment**: When `CONNECTOR_AUTO=true`, all new IP observables matching the connector scope are automatically enriched
- **Playbook Support**: This connector supports OpenCTI playbook automation
