import traceback

from connector import AbuseIPDBProcessor, ConnectorSettings
from connectors_sdk import InternalEnrichmentConnector

if __name__ == "__main__":
    # InternalEnrichmentConnector (connectors-sdk) listens to enrichment messages, checks
    # the scope and TLP, runs the processor, then sends the bundle (also for playbooks).
    # Any startup error prints the traceback and exits non-zero so Docker sees the failure.
    try:
        settings = ConnectorSettings()
        connector = InternalEnrichmentConnector(
            settings=settings,
            enrichment_processors=[AbuseIPDBProcessor()],
        )
        connector.start()
    except Exception:
        traceback.print_exc()
        exit(1)
