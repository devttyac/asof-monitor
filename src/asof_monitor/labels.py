"""Canonical plain-English UI labels for ASOF Monitor."""

from __future__ import annotations

from types import MappingProxyType

LABELS: MappingProxyType[str, str] = MappingProxyType(
    {
        "monitored_jobs": "Monitored Jobs",
        "newly_detected_jobs": "Newly Detected Jobs",
        "waiting_review": "Waiting Review",
        "already_monitored": "Already Monitored",
        "first_run_buffer_hrs": "First-Run Buffer (hrs)",
        "start_monitoring": "Start Monitoring",
        "recent_runs": "Recent Runs",
        "connected_machines": "Connected Machines",
        "mark_as_seen": "Mark as Seen",
        "mute_missed_alerts": "Mute Missed Alerts",
        "host_api_keys": "Host API Keys",
    }
)

MONITORED_JOBS: str = LABELS["monitored_jobs"]
NEWLY_DETECTED_JOBS: str = LABELS["newly_detected_jobs"]
WAITING_REVIEW: str = LABELS["waiting_review"]
ALREADY_MONITORED: str = LABELS["already_monitored"]
FIRST_RUN_BUFFER_HRS: str = LABELS["first_run_buffer_hrs"]
START_MONITORING: str = LABELS["start_monitoring"]
RECENT_RUNS: str = LABELS["recent_runs"]
CONNECTED_MACHINES: str = LABELS["connected_machines"]
MARK_AS_SEEN: str = LABELS["mark_as_seen"]
MUTE_MISSED_ALERTS: str = LABELS["mute_missed_alerts"]
HOST_API_KEYS: str = LABELS["host_api_keys"]


def get_label(key: str) -> str:
    """Return the canonical plain-English label for ``key``."""
    return LABELS[key]
