import os
import sqlite3
from contextlib import closing, contextmanager
from typing import Any, Iterator

VALID_TX_STATUSES = ("PENDING", "CONFIRMED", "FAILED")


class OffchainStorage:
    """SQLite off-chain audit storage with atomic BEGIN IMMEDIATE writes and GDPR Art. 17 crypto-shredding."""

    def __init__(self, db_path: str | None = None) -> None:
        self.db_path = db_path or os.getenv("OFFCHAIN_DB_PATH", "./tee-oracle/audit_store.db")
        parent = os.path.dirname(os.path.abspath(self.db_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        self.init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        return conn

    def init_schema(self) -> None:
        with closing(self._connect()) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS incidents (
                    incident_id TEXT PRIMARY KEY,
                    incident_round_id TEXT NOT NULL UNIQUE,
                    batch_id TEXT NOT NULL,
                    batch_seq INTEGER NOT NULL,
                    incident_type TEXT NOT NULL,
                    canonical_payload_json TEXT,
                    salt_hex TEXT,
                    telemetry_hash TEXT NOT NULL,
                    quorum_signatures_json TEXT NOT NULL,
                    tee_signature_hex TEXT NOT NULL,
                    witness_node_id TEXT,
                    witness_seq INTEGER,
                    tx_hash TEXT,
                    tx_status TEXT NOT NULL CHECK (tx_status IN ('PENDING', 'CONFIRMED', 'FAILED')),
                    created_at INTEGER NOT NULL,
                    UNIQUE (batch_id, batch_seq),
                    UNIQUE (witness_node_id, witness_seq, incident_type)
                );
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_incidents_batch_status_seq "
                "ON incidents (batch_id, tx_status, batch_seq);"
            )

    @contextmanager
    def begin_immediate(self) -> Iterator[sqlite3.Connection]:
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            yield conn
            conn.execute("COMMIT;")
        except Exception:
            try:
                conn.execute("ROLLBACK;")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

    def get_last_batch_seq(self, batch_id: str, conn: sqlite3.Connection | None = None) -> int:
        query = "SELECT COALESCE(MAX(batch_seq), 0) AS max_seq FROM incidents WHERE batch_id = ?;"
        if conn is not None:
            row = conn.execute(query, (batch_id,)).fetchone()
            return int(row["max_seq"])
        with closing(self._connect()) as own_conn:
            row = own_conn.execute(query, (batch_id,)).fetchone()
            return int(row["max_seq"])

    def insert_pending_incident(
        self,
        *,
        incident_id: str,
        incident_round_id: str,
        batch_id: str,
        batch_seq: int,
        incident_type: str,
        canonical_payload_json: str,
        salt_hex: str,
        telemetry_hash: str,
        quorum_signatures_json: str,
        tee_signature_hex: str,
        witness_node_id: str | None,
        witness_seq: int | None,
        created_at: int,
        conn: sqlite3.Connection | None = None,
    ) -> None:
        sql = """
            INSERT INTO incidents (
                incident_id,
                incident_round_id,
                batch_id,
                batch_seq,
                incident_type,
                canonical_payload_json,
                salt_hex,
                telemetry_hash,
                quorum_signatures_json,
                tee_signature_hex,
                witness_node_id,
                witness_seq,
                tx_hash,
                tx_status,
                created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 'PENDING', ?);
        """
        params = (
            incident_id,
            incident_round_id,
            batch_id,
            batch_seq,
            incident_type,
            canonical_payload_json,
            salt_hex,
            telemetry_hash,
            quorum_signatures_json,
            tee_signature_hex,
            witness_node_id,
            witness_seq,
            created_at,
        )
        if conn is not None:
            conn.execute(sql, params)
            return
        with self.begin_immediate() as tx_conn:
            tx_conn.execute(sql, params)

    def get_pending_batches(self) -> list[str]:
        with closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT DISTINCT batch_id FROM incidents WHERE tx_status = 'PENDING' ORDER BY batch_id ASC;"
            ).fetchall()
            return [str(r["batch_id"]) for r in rows]

    def get_pending_incidents_for_batch(self, batch_id: str) -> list[dict[str, Any]]:
        with closing(self._connect()) as conn:
            rows = conn.execute(
                """
                SELECT * FROM incidents
                WHERE batch_id = ? AND tx_status = 'PENDING'
                ORDER BY batch_seq ASC;
                """,
                (batch_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_incident(self, incident_id: str) -> dict[str, Any] | None:
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT * FROM incidents WHERE incident_id = ?;", (incident_id,)
            ).fetchone()
            return dict(row) if row is not None else None

    def get_incident_by_round(self, incident_round_id: str) -> dict[str, Any] | None:
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT * FROM incidents WHERE incident_round_id = ?;", (incident_round_id,)
            ).fetchone()
            return dict(row) if row is not None else None

    def mark_confirmed(self, incident_id: str, tx_hash: str) -> None:
        with self.begin_immediate() as conn:
            conn.execute(
                "UPDATE incidents SET tx_status = 'CONFIRMED', tx_hash = ? WHERE incident_id = ?;",
                (tx_hash, incident_id),
            )

    def mark_failed(self, incident_id: str, tx_hash: str | None = None) -> None:
        with self.begin_immediate() as conn:
            conn.execute(
                "UPDATE incidents SET tx_status = 'FAILED', tx_hash = COALESCE(?, tx_hash) WHERE incident_id = ?;",
                (tx_hash, incident_id),
            )

    def crypto_shred(self, incident_id: str) -> bool:
        """Erase salt_hex and canonical_payload_json per GDPR Art. 17 while retaining anonymous metadata."""
        with self.begin_immediate() as conn:
            cur = conn.execute(
                """
                UPDATE incidents
                SET salt_hex = NULL, canonical_payload_json = NULL
                WHERE incident_id = ?;
                """,
                (incident_id,),
            )
            return cur.rowcount > 0
