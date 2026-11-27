"""
CyberDefense Cross-Alert Correlator
===================================
Links related alerts (by source IP or target asset) across a sliding time window
so multi-stage kill-chains (e.g., port scan -> brute force -> exfiltration) are connected.
"""

from datetime import timedelta

from cyberdefense.models import Alert


class CrossAlertCorrelator:
    """Tracks recent alerts and identifies multi-stage attack correlations."""

    def __init__(self, correlation_window_seconds: int = 1800):
        self.window_seconds = correlation_window_seconds
        self._alerts: list[Alert] = []

    def register_alert(self, alert: Alert) -> list[str]:
        """Record a new alert and return IDs of earlier related alerts."""
        cutoff = alert.timestamp - timedelta(seconds=self.window_seconds)
        self._alerts = [a for a in self._alerts if a.timestamp >= cutoff]

        correlated_ids: list[str] = []
        for prev in self._alerts:
            if prev.id == alert.id:
                continue
            same_source = bool(prev.source_ip and prev.source_ip == alert.source_ip)
            overlapping_target = bool(
                prev.target and alert.target and (prev.target in alert.target or alert.target in prev.target)
            )
            if same_source or overlapping_target:
                correlated_ids.append(prev.id)

        self._alerts.append(alert)
        return correlated_ids

    def get_recent_alerts(self, limit: int = 10) -> list[Alert]:
        """Return up to `limit` most recent alerts."""
        return self._alerts[-limit:]

    def reset(self) -> None:
        """Clear stored correlation history."""
        self._alerts.clear()
