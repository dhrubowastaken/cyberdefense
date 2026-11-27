"""
Threat Intelligence Agent
=========================
Monitors local threat intelligence IOC feeds and trusted internal asset inventories.
Provides clear IP reputation, threat actor tags, and MITRE ATT&CK guidance.
"""

import json
import logging
import re
from pathlib import Path
from typing import Any

from cyberdefense.config import settings
from cyberdefense.models import ThreatIntelResult

logger = logging.getLogger("cyberdefense.agents.threat_intel")


class ThreatIntelAgent:
    """
    Agent 3: Threat Intelligence Analyst.
    Cross-checks source/destination IPs and accounts against IOC feeds and trusted allowlists.
    """

    def __init__(self, feed_path: str | Path | None = None):
        self.name = "ThreatIntelAgent"
        self.feed_path = Path(feed_path or settings.threat_intel.feed_path)
        self._feed: dict[str, Any] = {}
        self.reload_feed()

    def reload_feed(self) -> None:
        """Load IOC and trusted asset records from threat_intel_feed.json."""
        if not self.feed_path.exists():
            logger.warning(f"Threat intel feed not found at {self.feed_path}; using empty feed.")
            self._feed = {}
            return
        try:
            with open(self.feed_path, "r", encoding="utf-8") as f:
                self._feed = json.load(f)
        except Exception as e:
            logger.error(f"Failed to load threat intel feed: {e}")
            self._feed = {}

    def lookup(self, source_ip: str, target: str = "", user: str = "-") -> ThreatIntelResult:
        """
        Evaluate IP and target/user reputation against Threat Intelligence feeds.
        """
        malicious_ips = self._feed.get("malicious_ips", {})
        trusted_assets = self._feed.get("trusted_assets", {})
        trusted_accounts = set(self._feed.get("trusted_service_accounts", []))
        feed_name = self._feed.get("feed_name", "Local Threat Intel Feed")

        # 1. Check known malicious IOCs (source or destination)
        for candidate_ip in (source_ip, self._extract_ip(target)):
            if candidate_ip and candidate_ip in malicious_ips:
                ioc = malicious_ips[candidate_ip]
                return ThreatIntelResult(
                    ip=candidate_ip,
                    reputation="MALICIOUS",
                    reputation_score=float(ioc.get("reputation_score", 0.9)),
                    feed_source=ioc.get("source", feed_name),
                    tags=list(ioc.get("tags", [])),
                    summary=f"Known IOC match ({ioc.get('category', 'THREAT')}): {ioc.get('description', '')}",
                )

        # 2. Check trusted internal asset inventory & service accounts
        target_ip = self._extract_ip(target)
        if source_ip in trusted_assets and (not target_ip or target_ip in trusted_assets):
            asset = trusted_assets[source_ip]
            return ThreatIntelResult(
                ip=source_ip,
                reputation="TRUSTED_INTERNAL",
                reputation_score=0.05,
                feed_source="Internal Trusted Asset Inventory",
                tags=["trusted-asset", asset.get("criticality", "MEDIUM").lower()],
                summary=f"Trusted internal asset: {asset.get('role', 'Authorized Host')} (Owner: {asset.get('owner', 'IT')}).",
            )

        if user and user in trusted_accounts and target_ip in trusted_assets:
            asset = trusted_assets[target_ip]
            return ThreatIntelResult(
                ip=source_ip,
                reputation="TRUSTED_INTERNAL",
                reputation_score=0.08,
                feed_source="Internal Trusted Asset Inventory",
                tags=["trusted-service", "authorized-ops"],
                summary=f"Trusted service account '{user}' communicating with {asset.get('role', target_ip)}.",
            )

        # 3. Unknown / unindexed IP
        is_private = source_ip.startswith(("10.", "192.168.", "172.16.", "127."))
        score = 0.45 if is_private else 0.65
        return ThreatIntelResult(
            ip=source_ip,
            reputation="UNKNOWN",
            reputation_score=score,
            feed_source=feed_name,
            tags=["unindexed-internal" if is_private else "external-untrusted"],
            summary=(
                f"IP {source_ip} is not listed on trusted asset inventory ({'local network' if is_private else 'external IP'})."
            ),
        )

    @staticmethod
    def _extract_ip(text: str) -> str:
        match = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text or "")
        return match.group(0) if match else ""
