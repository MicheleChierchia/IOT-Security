"""Unit tests for Fase 4: XACML PEP/PDP, FailureDetector, and PBFT Hybrid Quorum."""

from __future__ import annotations

import sys
import tempfile
import time
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

REPO_ROOT = Path(__file__).resolve().parent.parent
DIST_DIR = REPO_ROOT / "distributed-nodes"
if str(DIST_DIR) not in sys.path:
    sys.path.insert(0, str(DIST_DIR))

from access_control_xacml import (
    PolicyDecisionPoint,
    PolicyEnforcementPoint,
    SeqStateStore,
    sign_payload_ecdsa,
)
from consensus_bft import PBFTConsensus, compute_incident_round_id
from failure_detector import FailureDetector, PeerStatus
from verifiable_credentials import load_vc


def _load_key(node_id: str) -> ec.EllipticCurvePrivateKey:
    pem = (DIST_DIR / "credentials" / f"{node_id}_private.pem").read_bytes()
    key = serialization.load_pem_private_key(pem, password=None)
    assert isinstance(key, ec.EllipticCurvePrivateKey)
    return key


class TestPhase4Distributed(unittest.TestCase):
    def setUp(self) -> None:
        self.creds_dir = DIST_DIR / "credentials"
        vc1 = load_vc(self.creds_dir / "node-1.vc.json")
        self.fw_hash = str(vc1["credentialSubject"]["authorizedFirmwareHash"])
        self.dev1 = str(vc1["credentialSubject"]["hardwareDeviceId"])
        self.batch1 = str(vc1["credentialSubject"]["authorizedBatches"][0])
        self.key1 = _load_key("node-1")
        self.key2 = _load_key("node-2")
        self.key3 = _load_key("node-3")

    def test_xacml_pep_permit_replay_stale_and_sig(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "pep_state.db"
            store = SeqStateStore(db_path)
            pdp = PolicyDecisionPoint(
                credentials_dir=self.creds_dir,
                firmware_whitelist={self.fw_hash},
                seq_store=store,
                enforce_replay=True,
            )
            pep = PolicyEnforcementPoint(pdp)
            now = int(time.time())

            frame = sign_payload_ecdsa(
                {
                    "batch_id": self.batch1,
                    "device_id": self.dev1,
                    "local_flags": {"sensor_tamper": False, "shock_detected": False, "temp_excursion": False},
                    "metrics": {"g_mag_mg": 1000, "temp_therm_x100": 420},
                    "msg_type": "TELEMETRY",
                    "node_id": "node-1",
                    "seq": 10,
                    "timestamp": now,
                },
                self.key1,
            )

            dec, parsed = pep.intercept("iot-security/ingress/telemetry", frame, now_ts=now)
            self.assertTrue(dec.permit, dec.reason)
            self.assertIsNotNone(parsed)

            # Replay with same seq after reloading SeqStateStore from disk.
            pdp2 = PolicyDecisionPoint(
                credentials_dir=self.creds_dir,
                firmware_whitelist={self.fw_hash},
                seq_store=SeqStateStore(db_path),
                enforce_replay=True,
            )
            dec_replay, _ = PolicyEnforcementPoint(pdp2).intercept(
                "iot-security/ingress/telemetry", frame, now_ts=now
            )
            self.assertFalse(dec_replay.permit)
            self.assertEqual(dec_replay.reason, "replay_or_non_monotonic_seq")

            # Topic mismatch.
            frame_next = dict(frame)
            frame_next["seq"] = 11
            frame_next = sign_payload_ecdsa(frame_next, self.key1)
            dec_topic, _ = pep.intercept("iot-security/ingress/alerts", frame_next, now_ts=now)
            self.assertFalse(dec_topic.permit)
            self.assertIn("topic_msg_type_mismatch", dec_topic.reason)

            # Stale timestamp (> 15 s).
            dec_stale, _ = pep.intercept("iot-security/ingress/telemetry", frame_next, now_ts=now + 20)
            self.assertFalse(dec_stale.permit)
            self.assertEqual(dec_stale.reason, "timestamp_stale")

            # Corrupted signature.
            bad_sig = dict(frame_next)
            bad_sig["signature_ecdsa"] = "30450221" + ("00" * 64)
            dec_sig, _ = pep.intercept("iot-security/ingress/telemetry", bad_sig, now_ts=now)
            self.assertFalse(dec_sig.permit)
            self.assertEqual(dec_sig.reason, "invalid_node_ecdsa_signature")

    def test_failure_detector_thresholds_and_failsafe(self) -> None:
        fd = FailureDetector(initial_time=100.0)
        self.assertEqual(fd.get_status("node-3", now=105.0), PeerStatus.ALIVE)
        self.assertEqual(fd.get_status("node-3", now=106.5), PeerStatus.SUSPECTED)
        fd.record_heartbeat("node-1", now=108.0)
        fd.record_heartbeat("node-2", now=108.0)
        self.assertEqual(fd.get_status("node-3", now=110.5), PeerStatus.DEAD)
        self.assertTrue(fd.has_quorum_capacity(now=110.5))

        # Two virtual validators DEAD -> fail-safe triggers.
        fd.record_heartbeat("node-1", now=118.0)
        self.assertEqual(fd.get_status("node-2", now=119.0), PeerStatus.DEAD)
        self.assertFalse(fd.has_quorum_capacity(now=119.0))

    def test_pbft_hybrid_quorum_witness_and_demo_rule(self) -> None:
        fd1 = FailureDetector(initial_time=0.0)
        fd2 = FailureDetector(initial_time=0.0)
        seqs = {"node-1": 0, "node-2": 0}

        def next_seq(nid: str) -> int:
            seqs[nid] += 1
            return seqs[nid]

        bft1 = PBFTConsensus("node-1", self.key1, fd1, lambda: next_seq("node-1"), demo_ignore_temp_excursion=True)
        bft2 = PBFTConsensus("node-2", self.key2, fd2, lambda: next_seq("node-2"), demo_ignore_temp_excursion=True)

        now_ts = 1797152430
        bft1.update_local_reading(2150, 2400, now_mono=1.0)
        bft2.update_local_reading(2160, 2350, now_mono=1.0)

        # Demo rule: TEMP_EXCURSION plausibility must be False.
        self.assertFalse(
            bft2.is_plausible({"incident_type": "TEMP_EXCURSION", "proposed_temp_x100": 2150}, now_mono=1.0)
        )

        # Hardware witness frame from node-0.
        witness = {
            "device_id": "ESP32-NODE-0-F59ABC",
            "local_flags": {"sensor_tamper": False, "shock_detected": True, "temp_excursion": False},
            "metrics": {"g_mag_mg": 2450, "temp_dht_x100": 2150, "temp_therm_x100": 2140},
            "msg_type": "TELEMETRY",
            "node_id": "node-0",
            "seq": 100,
            "timestamp": now_ts,
        }
        bft1.update_hardware_witness(witness)
        bft2.update_hardware_witness(witness)

        # node-1 proposes SHOCK_TAMPER and emits PRE-PREPARE + PREPARE.
        msgs1 = bft1.maybe_propose_incident(
            self.batch1, "SHOCK_TAMPER", 2400, 2150, now_ts=now_ts, now_mono=1.0
        )
        self.assertEqual([m["msg_type"] for m in msgs1], ["PBFT_PRE_PREPARE", "PBFT_PREPARE"])

        # node-2 receives PRE-PREPARE + PREPARE -> Hybrid Quorum (2 virtual + 1 witness) -> emits PREPARE + COMMIT!
        msgs2_all: list[dict] = []
        for m in msgs1:
            out2, _ = bft2.handle_consensus_message(m, now_ts=now_ts, now_mono=1.1)
            msgs2_all.extend(out2)
        self.assertIn("PBFT_PREPARE", [m["msg_type"] for m in msgs2_all])
        self.assertIn("PBFT_COMMIT", [m["msg_type"] for m in msgs2_all])

        # node-1 receives node-2's PREPARE and COMMIT -> Hybrid Quorum -> produces Quorum Certificate Bundle.
        bundle = None
        for m in msgs2_all:
            _, b = bft1.handle_consensus_message(m, now_ts=now_ts, now_mono=1.2)
            if b is not None:
                bundle = b

        self.assertIsNotNone(bundle)
        assert bundle is not None
        self.assertEqual(bundle["incident_round_id"], compute_incident_round_id(self.batch1, "SHOCK_TAMPER", now_ts))
        self.assertEqual(len(bundle["commit_votes"]), 2)
        self.assertIn("hardware_witness_frame", bundle)

    def test_pbft_view_change_and_equivocation(self) -> None:
        fd = FailureDetector(initial_time=0.0)
        seq = 0

        def next_s() -> int:
            nonlocal seq
            seq += 1
            return seq

        bft2 = PBFTConsensus("node-2", self.key2, fd, next_s, demo_ignore_temp_excursion=False)
        bft3 = PBFTConsensus("node-3", self.key3, fd, next_s, demo_ignore_temp_excursion=False)

        bft2.update_local_reading(1500, 2400, now_mono=0.0)
        # First trigger starts timer; after >= 4.0s node-2 emits PBFT_VIEW_CHANGE.
        self.assertEqual(bft2.maybe_propose_incident(self.batch1, "SHOCK_TAMPER", 2400, 1500, now_ts=100, now_mono=0.0), [])
        vc_msgs = bft2.maybe_propose_incident(self.batch1, "SHOCK_TAMPER", 2400, 1500, now_ts=104, now_mono=4.5)
        self.assertEqual(len(vc_msgs), 1)
        self.assertEqual(vc_msgs[0]["msg_type"], "PBFT_VIEW_CHANGE")

        # node-3 also emits PBFT_VIEW_CHANGE -> 2 votes advance view to 1 (node-2 becomes Primary).
        bft3.handle_consensus_message(vc_msgs[0], now_ts=104, now_mono=4.5)
        bft3.update_local_reading(1500, 2400, now_mono=0.0)
        bft3.maybe_propose_incident(self.batch1, "SHOCK_TAMPER", 2400, 1500, now_ts=100, now_mono=0.0)
        vc3 = bft3.maybe_propose_incident(self.batch1, "SHOCK_TAMPER", 2400, 1500, now_ts=104, now_mono=4.5)
        self.assertEqual(bft3.view, 1)
        bft2.handle_consensus_message(vc3[0], now_ts=104, now_mono=4.6)
        self.assertEqual(bft2.view, 1)
        self.assertEqual(bft2.current_primary(now_mono=4.6), "node-2")

        # Equivocation test: node-3 sends conflicting PREPARE digests.
        prop = bft2.maybe_propose_incident(self.batch1, "SHOCK_TAMPER", 2400, 1500, now_ts=105, now_mono=4.7)
        pre = prop[0]
        bft3.handle_consensus_message(pre, now_ts=105, now_mono=4.7)
        r_state = bft2.rounds[pre["incident_round_id"]]
        ok_vote = sign_payload_ecdsa(
            {
                "incident_round_id": pre["incident_round_id"],
                "msg_type": "PBFT_PREPARE",
                "node_id": "node-3",
                "proposal_digest": r_state.proposal_digest,
                "seq": 99,
                "timestamp": 105,
                "view": 1,
            },
            self.key3,
        )
        bad_vote = sign_payload_ecdsa(
            {
                "incident_round_id": pre["incident_round_id"],
                "msg_type": "PBFT_PREPARE",
                "node_id": "node-3",
                "proposal_digest": "a" * 64,
                "seq": 100,
                "timestamp": 105,
                "view": 1,
            },
            self.key3,
        )
        bft2.handle_consensus_message(ok_vote, now_ts=105, now_mono=4.8)
        self.assertIn("node-3", r_state.prepare_votes)
        bft2.handle_consensus_message(bad_vote, now_ts=105, now_mono=4.9)
        self.assertIn("node-3", r_state.equivocating_nodes)
        self.assertNotIn("node-3", r_state.prepare_votes)


if __name__ == "__main__":
    unittest.main()
