"""Simplified 3-phase PBFT consensus with Hybrid Quorum (Hardware Witness) and view-change."""

from __future__ import annotations

import hashlib
import logging
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from cryptography.hazmat.primitives.asymmetric import ec

from access_control_xacml import canonical_json_bytes, sign_payload_ecdsa
from failure_detector import FailureDetector

logger = logging.getLogger(__name__)

T_VIEW_CHANGE_SEC: float = 4.0
COOLDOWN_BUCKET_SEC: int = 30
QUORUM_SIZE: int = 3

ENVIRONMENTAL_INCIDENT_TYPES: frozenset[str] = frozenset({"TEMP_EXCURSION", "SHOCK_TAMPER"})


def compute_incident_round_id(batch_id: str, incident_type: str, timestamp: int) -> str:
    """Compute SHA256(batch_id || incident_type || primary_time_bucket) without view."""
    bucket = int(timestamp) // COOLDOWN_BUCKET_SEC
    raw = f"{batch_id}||{incident_type}||{bucket}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def build_proposal_payload(
    batch_id: str,
    incident_round_id: str,
    incident_type: str,
    primary_node_id: str,
    proposed_g_mag_mg: int,
    proposed_temp_x100: int,
    timestamp: int,
    view: int,
) -> dict[str, Any]:
    """Build canonical proposal_payload with keys ordered alphabetically."""
    return {
        "batch_id": batch_id,
        "incident_round_id": incident_round_id,
        "incident_type": incident_type,
        "primary_node_id": primary_node_id,
        "proposed_g_mag_mg": int(proposed_g_mag_mg),
        "proposed_temp_x100": int(proposed_temp_x100),
        "timestamp": int(timestamp),
        "view": int(view),
    }


def compute_proposal_digest(proposal_payload: dict[str, Any]) -> str:
    """Compute SHA-256 hex digest over compact canonical proposal_payload bytes."""
    return hashlib.sha256(canonical_json_bytes(proposal_payload, exclude_signature=False)).hexdigest()


@dataclass
class LocalReading:
    """Latest local sensor state used for plausibility checks."""

    temp_x100: int
    g_mag_mg: int
    timestamp: float


@dataclass
class RoundState:
    """Per-incident-round PBFT tracking state."""

    incident_round_id: str
    view: int
    proposal_payload: dict[str, Any]
    proposal_digest: str
    prepare_votes: dict[str, dict[str, Any]] = field(default_factory=dict)
    commit_votes: dict[str, dict[str, Any]] = field(default_factory=dict)
    seen_prepare_digests: dict[str, str] = field(default_factory=dict)
    seen_commit_digests: dict[str, str] = field(default_factory=dict)
    equivocating_nodes: set[str] = field(default_factory=set)
    prepared: bool = False
    committed: bool = False
    sent_prepare: bool = False
    sent_commit: bool = False


class PBFTConsensus:
    """PBFT state machine for virtual validators (node-1..node-3) with node-0 Hardware Witness."""

    def __init__(
        self,
        node_id: str,
        private_key: ec.EllipticCurvePrivateKey,
        failure_detector: FailureDetector,
        next_seq_fn: Callable[[], int],
        demo_ignore_temp_excursion: bool = True,
    ) -> None:
        self.node_id = node_id
        self.private_key = private_key
        self.failure_detector = failure_detector
        self.next_seq_fn = next_seq_fn
        self.demo_ignore_temp_excursion = demo_ignore_temp_excursion

        self.view: int = 0
        self.rounds: dict[str, RoundState] = {}
        self.cooldown_buckets: dict[tuple[str, str], int] = {}
        self.view_change_votes: dict[int, dict[str, dict[str, Any]]] = {}

        self.local_reading: LocalReading | None = None
        self.recent_shock: tuple[int, float] | None = None  # (g_mag_mg, monotonic_ts)
        self.hardware_witness_frame: dict[str, Any] | None = None
        self.pending_violation_since: float | None = None
        self.pending_violation_type: str | None = None
        self.view_change_sent_for_view: int = -1

    def update_local_reading(self, temp_x100: int, g_mag_mg: int, now_mono: float | None = None) -> None:
        """Update local sensor reading and record recent shock timestamp."""
        mono = float(time.monotonic() if now_mono is None else now_mono)
        self.local_reading = LocalReading(temp_x100=int(temp_x100), g_mag_mg=int(g_mag_mg), timestamp=mono)
        if g_mag_mg > 1800:
            self.recent_shock = (int(g_mag_mg), mono)

    def update_hardware_witness(self, frame: dict[str, Any]) -> None:
        """Store the latest PEP-verified TELEMETRY frame from physical node-0."""
        if frame.get("node_id") == "node-0" and frame.get("msg_type") == "TELEMETRY":
            self.hardware_witness_frame = frame

    def current_primary(self, now_mono: float | None = None) -> str | None:
        """Deterministically elect the Primary among non-DEAD virtual validators."""
        active = self.failure_detector.active_virtual_validators(now=now_mono)
        if len(active) < 2:
            return None
        return active[self.view % len(active)]

    def _witness_matches_incident(self, incident_type: str, ref_ts: int) -> dict[str, Any] | None:
        frame = self.hardware_witness_frame
        if not frame:
            return None
        w_ts = frame.get("timestamp")
        if not isinstance(w_ts, (int, float)) or abs(int(w_ts) - ref_ts) > COOLDOWN_BUCKET_SEC:
            return None
        flags = frame.get("local_flags", {})
        metrics = frame.get("metrics", {})
        if incident_type == "SHOCK_TAMPER":
            if flags.get("shock_detected") is True or int(metrics.get("g_mag_mg", 0)) > 1800:
                return frame
        elif incident_type == "TEMP_EXCURSION":
            t_ntc = int(metrics.get("temp_therm_x100", 400))
            if flags.get("temp_excursion") is True or t_ntc < 200 or t_ntc > 800:
                return frame
        return None

    def _has_hybrid_quorum(self, votes_count: int, incident_type: str, ref_ts: int) -> bool:
        if votes_count >= QUORUM_SIZE:
            return True
        if votes_count >= 2 and self._witness_matches_incident(incident_type, ref_ts) is not None:
            return True
        return False

    def is_plausible(self, proposal_payload: dict[str, Any], now_mono: float | None = None) -> bool:
        """Evaluate PBFT PREPARE plausibility rule against local reading."""
        if self.local_reading is None:
            return False
        incident_type = proposal_payload.get("incident_type")
        if incident_type == "TEMP_EXCURSION":
            if self.demo_ignore_temp_excursion:
                return False
            t_local = self.local_reading.temp_x100
            t_prop = int(proposal_payload.get("proposed_temp_x100", 400))
            violates_band = t_local < 200 or t_local > 800
            guard_band = (t_local < 250 or t_local > 750) and abs(t_local - t_prop) <= 150
            return violates_band or guard_band

        if incident_type == "SHOCK_TAMPER":
            mono = float(time.monotonic() if now_mono is None else now_mono)
            if self.local_reading.g_mag_mg > 1800:
                return True
            if self.recent_shock is not None:
                shock_g, shock_ts = self.recent_shock
                return shock_g > 1800 and abs(mono - shock_ts) <= 1.0
            return False

        return False

    def _sign_msg(self, body: dict[str, Any]) -> dict[str, Any]:
        return sign_payload_ecdsa(body, self.private_key)

    def _in_cooldown(self, batch_id: str, incident_type: str, ts: int) -> bool:
        bucket = ts // COOLDOWN_BUCKET_SEC
        return self.cooldown_buckets.get((batch_id, incident_type)) == bucket

    def _mark_cooldown(self, batch_id: str, incident_type: str, ts: int) -> None:
        self.cooldown_buckets[(batch_id, incident_type)] = ts // COOLDOWN_BUCKET_SEC

    def maybe_propose_incident(
        self,
        batch_id: str,
        incident_type: str,
        g_mag_mg: int,
        temp_x100: int,
        now_ts: int | None = None,
        now_mono: float | None = None,
    ) -> list[dict[str, Any]]:
        """Propose PRE-PREPARE if Primary, or trigger view-change after T_view_change=4.0s."""
        if incident_type not in ENVIRONMENTAL_INCIDENT_TYPES:
            return []
        if not self.failure_detector.has_quorum_capacity(now=now_mono):
            logger.warning("%s: quorum capacity < 2, PBFT paused (fail-safe)", self.node_id)
            return []

        ts = int(time.time() if now_ts is None else now_ts)
        mono = float(time.monotonic() if now_mono is None else now_mono)

        if self._in_cooldown(batch_id, incident_type, ts):
            return []

        round_id = compute_incident_round_id(batch_id, incident_type, ts)
        if round_id in self.rounds:
            self.pending_violation_since = None
            return []

        primary = self.current_primary(now_mono=mono)
        if primary is None:
            return []

        out_msgs: list[dict[str, Any]] = []
        if primary == self.node_id:
            proposal = build_proposal_payload(
                batch_id=batch_id,
                incident_round_id=round_id,
                incident_type=incident_type,
                primary_node_id=self.node_id,
                proposed_g_mag_mg=g_mag_mg,
                proposed_temp_x100=temp_x100,
                timestamp=ts,
                view=self.view,
            )
            digest = compute_proposal_digest(proposal)
            pre_prepare = self._sign_msg(
                {
                    "incident_round_id": round_id,
                    "msg_type": "PBFT_PRE_PREPARE",
                    "node_id": self.node_id,
                    "proposal_payload": proposal,
                    "seq": self.next_seq_fn(),
                    "timestamp": ts,
                    "view": self.view,
                }
            )
            state = RoundState(
                incident_round_id=round_id,
                view=self.view,
                proposal_payload=proposal,
                proposal_digest=digest,
            )
            self.rounds[round_id] = state
            self._mark_cooldown(batch_id, incident_type, ts)
            out_msgs.append(pre_prepare)
            self.pending_violation_since = None

            if self.is_plausible(proposal, now_mono=mono):
                prep = self._emit_prepare(state, ts)
                if prep is not None:
                    out_msgs.append(prep)
            return out_msgs

        # Non-Primary: start view-change timer if Primary does not emit PRE-PREPARE within 4.0 s.
        if self.pending_violation_type != incident_type or self.pending_violation_since is None:
            self.pending_violation_type = incident_type
            self.pending_violation_since = mono
        elif (
            mono - self.pending_violation_since >= T_VIEW_CHANGE_SEC
            and self.view_change_sent_for_view != self.view
        ):
            self.view_change_sent_for_view = self.view
            vc_msg = self._sign_msg(
                {
                    "msg_type": "PBFT_VIEW_CHANGE",
                    "new_view": self.view + 1,
                    "node_id": self.node_id,
                    "reason": "PRIMARY_TIMEOUT",
                    "seq": self.next_seq_fn(),
                    "timestamp": ts,
                    "view": self.view,
                }
            )
            logger.warning("%s: Primary %s timeout -> PBFT_VIEW_CHANGE new_view=%d", self.node_id, primary, self.view + 1)
            out_msgs.append(vc_msg)
            self._record_view_change(vc_msg, now_mono=mono)

        return out_msgs

    def _emit_prepare(self, state: RoundState, ts: int) -> dict[str, Any] | None:
        if state.sent_prepare:
            return None
        state.sent_prepare = True
        prep = self._sign_msg(
            {
                "incident_round_id": state.incident_round_id,
                "msg_type": "PBFT_PREPARE",
                "node_id": self.node_id,
                "proposal_digest": state.proposal_digest,
                "seq": self.next_seq_fn(),
                "timestamp": ts,
                "view": state.view,
            }
        )
        self._record_prepare_vote(state, prep)
        return prep

    def _emit_commit(self, state: RoundState, ts: int) -> dict[str, Any] | None:
        if state.sent_commit:
            return None
        state.sent_commit = True
        commit_msg = self._sign_msg(
            {
                "incident_round_id": state.incident_round_id,
                "msg_type": "PBFT_COMMIT",
                "node_id": self.node_id,
                "proposal_digest": state.proposal_digest,
                "seq": self.next_seq_fn(),
                "timestamp": ts,
                "view": state.view,
            }
        )
        self._record_commit_vote(state, commit_msg)
        return commit_msg

    def _record_prepare_vote(self, state: RoundState, msg: dict[str, Any]) -> bool:
        """Record PREPARE vote; returns False if equivocation detected."""
        sender = str(msg["node_id"])
        digest = str(msg["proposal_digest"])
        if sender in state.equivocating_nodes:
            return False
        prev_digest = state.seen_prepare_digests.get(sender)
        if prev_digest is not None and prev_digest != digest:
            logger.error(
                "BYZANTINE_EQUIVOCATION detected on PREPARE from %s (round=%s)",
                sender,
                state.incident_round_id[:12],
            )
            state.equivocating_nodes.add(sender)
            state.prepare_votes.pop(sender, None)
            state.commit_votes.pop(sender, None)
            return False
        state.seen_prepare_digests[sender] = digest
        if digest == state.proposal_digest:
            state.prepare_votes[sender] = msg
        return True

    def _record_commit_vote(self, state: RoundState, msg: dict[str, Any]) -> bool:
        """Record COMMIT vote; returns False if equivocation detected."""
        sender = str(msg["node_id"])
        digest = str(msg["proposal_digest"])
        if sender in state.equivocating_nodes:
            return False
        prev_digest = state.seen_commit_digests.get(sender)
        if prev_digest is not None and prev_digest != digest:
            logger.error(
                "BYZANTINE_EQUIVOCATION detected on COMMIT from %s (round=%s)",
                sender,
                state.incident_round_id[:12],
            )
            state.equivocating_nodes.add(sender)
            state.prepare_votes.pop(sender, None)
            state.commit_votes.pop(sender, None)
            return False
        state.seen_commit_digests[sender] = digest
        if digest == state.proposal_digest:
            state.commit_votes[sender] = msg
        return True

    def _record_view_change(self, msg: dict[str, Any], now_mono: float | None = None) -> bool:
        new_view = int(msg.get("new_view", -1))
        sender = str(msg.get("node_id", ""))
        if new_view <= self.view or not sender:
            return False
        bucket = self.view_change_votes.setdefault(new_view, {})
        bucket[sender] = msg
        old_primary = self.current_primary(now_mono=now_mono)
        primary_dead = old_primary is not None and self.failure_detector.is_dead(old_primary, now=now_mono)
        if len(bucket) >= 2 or (len(bucket) >= 1 and primary_dead):
            self.view = new_view
            self.pending_violation_since = None
            self.view_change_sent_for_view = -1
            logger.warning("%s: advanced PBFT view -> %d (primary=%s)", self.node_id, self.view, self.current_primary(now_mono))
            return True
        return False

    def handle_consensus_message(
        self,
        msg: dict[str, Any],
        now_ts: int | None = None,
        now_mono: float | None = None,
    ) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
        """Process a PEP-verified PBFT message; returns (outgoing_consensus_msgs, quorum_bundle_or_None)."""
        if not self.failure_detector.has_quorum_capacity(now=now_mono):
            return [], None

        ts = int(time.time() if now_ts is None else now_ts)
        mono = float(time.monotonic() if now_mono is None else now_mono)
        msg_type = msg.get("msg_type")
        out_msgs: list[dict[str, Any]] = []
        bundle: dict[str, Any] | None = None

        if msg_type == "PBFT_VIEW_CHANGE":
            self._record_view_change(msg, now_mono=mono)
            return out_msgs, None

        round_id = str(msg.get("incident_round_id", ""))
        if not round_id:
            return out_msgs, None

        if msg_type == "PBFT_PRE_PREPARE":
            proposal = msg.get("proposal_payload")
            if not isinstance(proposal, dict):
                return out_msgs, None
            expected_primary = self.current_primary(now_mono=mono)
            if msg.get("node_id") != expected_primary or int(msg.get("view", -1)) != self.view:
                return out_msgs, None
            expected_round = compute_incident_round_id(
                str(proposal["batch_id"]),
                str(proposal["incident_type"]),
                int(proposal["timestamp"]),
            )
            if expected_round != round_id or proposal.get("incident_round_id") != round_id:
                return out_msgs, None

            digest = compute_proposal_digest(proposal)
            state = self.rounds.get(round_id)
            if state is None:
                state = RoundState(
                    incident_round_id=round_id,
                    view=self.view,
                    proposal_payload=proposal,
                    proposal_digest=digest,
                )
                self.rounds[round_id] = state
            self.pending_violation_since = None

            if self.is_plausible(proposal, now_mono=mono):
                prep = self._emit_prepare(state, ts)
                if prep is not None:
                    out_msgs.append(prep)
            return out_msgs, None

        state = self.rounds.get(round_id)
        if state is None:
            return out_msgs, None

        if msg_type == "PBFT_PREPARE":
            self._record_prepare_vote(state, msg)
        elif msg_type == "PBFT_COMMIT":
            self._record_commit_vote(state, msg)

        incident_type = str(state.proposal_payload["incident_type"])
        prop_ts = int(state.proposal_payload["timestamp"])

        if not state.prepared and self._has_hybrid_quorum(len(state.prepare_votes), incident_type, prop_ts):
            state.prepared = True
            if self.is_plausible(state.proposal_payload, now_mono=mono):
                commit_msg = self._emit_commit(state, ts)
                if commit_msg is not None:
                    out_msgs.append(commit_msg)

        if state.prepared and not state.committed and self._has_hybrid_quorum(len(state.commit_votes), incident_type, prop_ts):
            state.committed = True
            self._mark_cooldown(str(state.proposal_payload["batch_id"]), incident_type, prop_ts)
            witness = self._witness_matches_incident(incident_type, prop_ts)
            commit_votes = [
                {
                    "node_id": vote["node_id"],
                    "seq": vote["seq"],
                    "signature_ecdsa": vote["signature_ecdsa"],
                }
                for vote in sorted(state.commit_votes.values(), key=lambda v: str(v["node_id"]))
            ]
            bundle = {
                "commit_votes": commit_votes,
                "incident_round_id": state.incident_round_id,
                "proposal_payload": state.proposal_payload,
            }
            if witness is not None:
                bundle["hardware_witness_frame"] = witness
            logger.info(
                "%s: COMMITTED round=%s type=%s votes=%d witness=%s",
                self.node_id,
                state.incident_round_id[:12],
                incident_type,
                len(commit_votes),
                "yes" if witness is not None else "no",
            )

        return out_msgs, bundle
