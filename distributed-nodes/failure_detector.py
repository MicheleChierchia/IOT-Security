"""Timeout-based Failure Detector with fixed BFT quorum (N=4, f=1, quorum=3)."""

from __future__ import annotations

import logging
import time
from enum import Enum

logger = logging.getLogger(__name__)

HEARTBEAT_INTERVAL_SEC: float = 2.0
SUSPECTED_TIMEOUT_SEC: float = 3.0 * HEARTBEAT_INTERVAL_SEC  # 6.0 s
DEAD_TIMEOUT_SEC: float = 5.0 * HEARTBEAT_INTERVAL_SEC       # 10.0 s
FIXED_QUORUM: int = 3

ALL_NODES: tuple[str, ...] = ("node-0", "node-1", "node-2", "node-3")
VIRTUAL_VALIDATORS: tuple[str, ...] = ("node-1", "node-2", "node-3")


class PeerStatus(str, Enum):
    """Liveness state of a cluster peer."""

    ALIVE = "ALIVE"
    SUSPECTED = "SUSPECTED"
    DEAD = "DEAD"


class FailureDetector:
    """Tracks peer heartbeats and classifies peers as ALIVE, SUSPECTED, or DEAD."""

    def __init__(
        self,
        peers: tuple[str, ...] = ALL_NODES,
        suspected_timeout: float = SUSPECTED_TIMEOUT_SEC,
        dead_timeout: float = DEAD_TIMEOUT_SEC,
        initial_time: float | None = None,
    ) -> None:
        self.peers = peers
        self.suspected_timeout = suspected_timeout
        self.dead_timeout = dead_timeout
        start_ts = float(time.monotonic() if initial_time is None else initial_time)
        self._last_seen: dict[str, float] = {peer: start_ts for peer in peers}
        self._statuses: dict[str, PeerStatus] = {peer: PeerStatus.ALIVE for peer in peers}

    def record_heartbeat(self, node_id: str, now: float | None = None) -> None:
        """Record a valid frame or heartbeat from node_id."""
        if node_id not in self._last_seen:
            return
        ts = float(time.monotonic() if now is None else now)
        self._last_seen[node_id] = ts
        if self._statuses.get(node_id) != PeerStatus.ALIVE:
            logger.info("Peer %s recovered -> ALIVE", node_id)
        self._statuses[node_id] = PeerStatus.ALIVE

    def evaluate(self, now: float | None = None) -> dict[str, PeerStatus]:
        """Recompute liveness status for all tracked peers."""
        ts = float(time.monotonic() if now is None else now)
        for peer in self.peers:
            elapsed = ts - self._last_seen[peer]
            prev = self._statuses[peer]
            if elapsed > self.dead_timeout:
                nxt = PeerStatus.DEAD
            elif elapsed > self.suspected_timeout:
                nxt = PeerStatus.SUSPECTED
            else:
                nxt = PeerStatus.ALIVE
            if nxt != prev:
                logger.warning("Peer %s transition %s -> %s (silence=%.2fs)", peer, prev.value, nxt.value, elapsed)
                self._statuses[peer] = nxt
        return dict(self._statuses)

    def get_status(self, node_id: str, now: float | None = None) -> PeerStatus:
        """Return current liveness status of node_id."""
        self.evaluate(now=now)
        return self._statuses.get(node_id, PeerStatus.DEAD)

    def is_dead(self, node_id: str, now: float | None = None) -> bool:
        """Return True if node_id is classified as DEAD."""
        return self.get_status(node_id, now=now) == PeerStatus.DEAD

    def active_virtual_validators(self, now: float | None = None) -> list[str]:
        """Return sorted list of virtual validators (node-1..node-3) not DEAD."""
        statuses = self.evaluate(now=now)
        return [n for n in VIRTUAL_VALIDATORS if statuses.get(n) != PeerStatus.DEAD]

    def has_quorum_capacity(self, now: float | None = None) -> bool:
        """Fail-safe: halt consensus if 2 or more virtual validators are DEAD."""
        return len(self.active_virtual_validators(now=now)) >= 2

    def signal_reliability(self, now: float | None = None) -> float:
        """Normalized cluster liveness ratio [0.0, 1.0] for risk assessment."""
        statuses = self.evaluate(now=now)
        alive = sum(1 for s in statuses.values() if s == PeerStatus.ALIVE)
        return alive / float(len(self.peers)) if self.peers else 0.0
