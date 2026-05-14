"""
database.py - SQLite database management for the ground station.

Tables:
  telemetry        - telemetry data from satellite
  users            - system users with bcrypt-hashed passwords
  event_log        - action log: commands, connections, errors
  key_log          - DH key exchange history
  anomalies        - detected anomalies
"""

import sqlite3
import hashlib
import time
import os
import json
import logging
import threading
from typing import List, Optional, Dict, Any, Tuple
from contextlib import contextmanager
from dataclasses import dataclass
from enum import IntEnum

import bcrypt

logger = logging.getLogger(__name__)


# ─── User Roles ─────────────────────────────────────────────────────────────────

class UserRole(IntEnum):
    VIEWER   = 1  # view only
    OPERATOR = 2  # standard commands
    ADMIN    = 3  # full access: users, critical commands, firmware

    @property
    def label(self) -> str:
        return {1: 'Viewer', 2: 'Operator', 3: 'Admin'}[self.value]


@dataclass
class User:
    id: int
    username: str
    role: UserRole
    created_at: float
    last_login: Optional[float]
    is_active: bool


@dataclass
class TelemetryRecord:
    id: int
    received_at: float
    satellite_id: str
    temperature: float
    battery_voltage: float
    battery_percent: float
    solar_current_ma: float
    altitude_km: float
    velocity_kmps: float
    signal_strength_dbm: float
    cpu_temp: float
    memory_percent: float
    error_count: int
    orbit_number: int
    state: int
    raw_json: str


@dataclass
class EventLogRecord:
    id: int
    timestamp: float
    event_type: str   # 'command', 'login', 'logout', 'key_exchange', 'anomaly', 'error', 'distress'
    username: Optional[str]
    satellite_id: Optional[str]
    details: str
    severity: str     # 'info', 'warning', 'critical'


# ─── Database ─────────────────────────────────────────────────────────────

class Database:
    def __init__(self, db_path: str = 'satellite_comm.db', bcrypt_rounds: int = 12):
        self.db_path = db_path
        self._bcrypt_rounds = bcrypt_rounds
        # persistent connection with lock for thread-safety
        self._connection = sqlite3.connect(db_path, check_same_thread=False, timeout=30)
        self._connection.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        self._init_db()
        self._ensure_default_admin()

 # ─── User Roles ──────────────────────────────────────────────────────────────────

    def _init_db(self):
        with self._conn() as conn:
            conn.executescript("""
            PRAGMA journal_mode=WAL;
            PRAGMA foreign_keys=ON;

            CREATE TABLE IF NOT EXISTS users (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                username    TEXT    NOT NULL UNIQUE,
                password_hash TEXT  NOT NULL,
                role        INTEGER NOT NULL DEFAULT 1,
                created_at  REAL    NOT NULL,
                last_login  REAL,
                is_active   INTEGER NOT NULL DEFAULT 1
            );

            CREATE TABLE IF NOT EXISTS telemetry (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                received_at     REAL    NOT NULL,
                satellite_id    TEXT    NOT NULL,
                temperature     REAL,
                battery_voltage REAL,
                battery_percent REAL,
                solar_current_ma REAL,
                altitude_km     REAL,
                velocity_kmps   REAL,
                signal_strength_dbm REAL,
                cpu_temp        REAL,
                memory_percent  REAL,
                error_count     INTEGER,
                orbit_number    INTEGER,
                state           INTEGER,
                raw_json        TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_telemetry_time ON telemetry(received_at);

            CREATE TABLE IF NOT EXISTS event_log (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp   REAL    NOT NULL,
                event_type  TEXT    NOT NULL,
                username    TEXT,
                satellite_id TEXT,
                details     TEXT    NOT NULL,
                severity    TEXT    NOT NULL DEFAULT 'info'
            );

            CREATE INDEX IF NOT EXISTS idx_log_time ON event_log(timestamp);

            CREATE TABLE IF NOT EXISTS key_exchange_log (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp       REAL    NOT NULL,
                satellite_id    TEXT    NOT NULL,
                key_id          TEXT    NOT NULL,
                direction       TEXT    NOT NULL  -- 'ground_to_sat' or 'sat_to_ground'
            );

            CREATE TABLE IF NOT EXISTS anomalies (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp   REAL    NOT NULL,
                satellite_id TEXT,
                anomaly_type TEXT   NOT NULL,
                severity    TEXT    NOT NULL,
                description TEXT    NOT NULL,
                resolved    INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS firmware_updates (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp       REAL    NOT NULL,
                satellite_id    TEXT    NOT NULL,
                version         TEXT    NOT NULL,
                sha256_hash     TEXT    NOT NULL,
                applied_by      TEXT,
                success         INTEGER NOT NULL DEFAULT 0
            );
            """)
        logger.info(f"Database initialised: {self.db_path}")

    def _ensure_default_admin(self):
        """Create default admin if no users exist."""
        # check count without holding lock - prevents deadlock with create_user
        with self._lock:
            count = self._connection.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        if count == 0:
            self.create_user('admin', 'admin123', UserRole.ADMIN)
            self.create_user('operator', 'op123', UserRole.OPERATOR)
            self.create_user('viewer', 'view123', UserRole.VIEWER)
            logger.info("Default users created: admin/admin123, operator/op123, viewer/view123")

    @contextmanager
    def _conn(self):
        with self._lock:
            try:
                yield self._connection
                self._connection.commit()
            except Exception:
                self._connection.rollback()
                raise

    # ─── User Management ──────────────────────────────────────────────────────────

    def create_user(self, username: str, password: str, role: UserRole) -> bool:
        """Create new user with bcrypt-hashed password."""
        try:
            password_hash = bcrypt.hashpw(
                password.encode('utf-8'),
                bcrypt.gensalt(rounds=self._bcrypt_rounds)
            ).decode('utf-8')
            with self._conn() as conn:
                conn.execute(
                    "INSERT INTO users (username, password_hash, role, created_at) VALUES (?,?,?,?)",
                    (username, password_hash, int(role), time.time())
                )
            self.log_event('user_created', username=None, details=f'User created: {username} (role: {role.label})')
            return True
        except sqlite3.IntegrityError:
            return False

    def verify_user(self, username: str, password: str) -> Optional[User]:
        """Verify user credentials. Returns User on success, None on failure."""
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM users WHERE username=? AND is_active=1", (username,)
            ).fetchone()
            if row is None:
                return None
            stored_hash = row['password_hash'].encode('utf-8')
            if not bcrypt.checkpw(password.encode('utf-8'), stored_hash):
                return None
 #
            conn.execute(
                "UPDATE users SET last_login=? WHERE id=?",
                (time.time(), row['id'])
            )
            return User(
                id=row['id'],
                username=row['username'],
                role=UserRole(row['role']),
                created_at=row['created_at'],
                last_login=time.time(),
                is_active=bool(row['is_active']),
            )

    def get_all_users(self) -> List[User]:
        with self._conn() as conn:
            rows = conn.execute("SELECT * FROM users ORDER BY id").fetchall()
            return [User(
                id=r['id'], username=r['username'], role=UserRole(r['role']),
                created_at=r['created_at'], last_login=r['last_login'],
                is_active=bool(r['is_active'])
            ) for r in rows]

    def update_user_role(self, username: str, new_role: UserRole, by_admin: str):
        with self._conn() as conn:
            conn.execute("UPDATE users SET role=? WHERE username=?", (int(new_role), username))
        self.log_event('role_change', username=by_admin,
                       details=f'Role changed: {username} -> {new_role.label}')

    def deactivate_user(self, username: str, by_admin: str):
        with self._conn() as conn:
            conn.execute("UPDATE users SET is_active=0 WHERE username=?", (username,))
        self.log_event('user_deactivated', username=by_admin,
                       details=f'User deactivated: {username}')

    def change_password(self, username: str, new_password: str) -> bool:
        new_hash = bcrypt.hashpw(new_password.encode(), bcrypt.gensalt(self._bcrypt_rounds)).decode()
        with self._conn() as conn:
            conn.execute("UPDATE users SET password_hash=? WHERE username=?", (new_hash, username))
        return True

    # ─── User Management ──────────────────────────────────────────────────────────

    def save_telemetry(self, satellite_id: str, data: dict):
        with self._conn() as conn:
            conn.execute("""
                INSERT INTO telemetry
                (received_at, satellite_id, temperature, battery_voltage, battery_percent,
                 solar_current_ma, altitude_km, velocity_kmps, signal_strength_dbm,
                 cpu_temp, memory_percent, error_count, orbit_number, state, raw_json)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """, (
                time.time(), satellite_id,
                data.get('temperature'), data.get('battery_voltage'),
                data.get('battery_percent'), data.get('solar_current_ma'),
                data.get('altitude_km'), data.get('velocity_kmps'),
                data.get('signal_strength_dbm'), data.get('cpu_temp'),
                data.get('memory_percent'), data.get('error_count'),
                data.get('orbit_number'), data.get('state'),
                json.dumps(data),
            ))

    def get_telemetry(self, satellite_id: str, limit: int = 100,
                      since: Optional[float] = None) -> List[dict]:
        query = "SELECT * FROM telemetry WHERE satellite_id=?"
        params: list = [satellite_id]
        if since:
            query += " AND received_at >= ?"
            params.append(since)
        query += " ORDER BY received_at DESC LIMIT ?"
        params.append(limit)
        with self._conn() as conn:
            rows = conn.execute(query, params).fetchall()
            return [dict(r) for r in rows]

    def get_latest_telemetry(self, satellite_id: str) -> Optional[dict]:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM telemetry WHERE satellite_id=? ORDER BY received_at DESC LIMIT 1",
                (satellite_id,)
            ).fetchone()
            return dict(row) if row else None

 # ─── ────────────────────────────────────────────────────────────

    def log_event(self, event_type: str, username: Optional[str] = None,
                  satellite_id: Optional[str] = None, details: str = '',
                  severity: str = 'info'):
        with self._conn() as conn:
            conn.execute(
                "INSERT INTO event_log (timestamp, event_type, username, satellite_id, details, severity) VALUES (?,?,?,?,?,?)",
                (time.time(), event_type, username, satellite_id, details, severity)
            )

    def get_event_log(self, limit: int = 200, since: Optional[float] = None,
                      event_type: Optional[str] = None) -> List[dict]:
        query = "SELECT * FROM event_log WHERE 1=1"
        params: list = []
        if since:
            query += " AND timestamp >= ?"
            params.append(since)
        if event_type:
            query += " AND event_type=?"
            params.append(event_type)
        query += " ORDER BY timestamp DESC LIMIT ?"
        params.append(limit)
        with self._conn() as conn:
            rows = conn.execute(query, params).fetchall()
            return [dict(r) for r in rows]

    def get_recent_log_text(self, n_lines: int = 50) -> str:
        """Return recent log lines as text (for anomaly analysis)."""
        rows = self.get_event_log(limit=n_lines)
        lines = []
        for r in reversed(rows):
            t = time.strftime('%H:%M:%S', time.localtime(r['timestamp']))
            lines.append(f"[{t}] [{r['severity'].upper()}] {r['event_type']}: {r['details']}")
        return '\n'.join(lines)

    # ─── Anomalies ─────────────────────────────────────────────────────────────────

    def save_anomaly(self, satellite_id: Optional[str], anomaly_type: str,
                     severity: str, description: str):
        with self._conn() as conn:
            conn.execute(
                "INSERT INTO anomalies (timestamp, satellite_id, anomaly_type, severity, description) VALUES (?,?,?,?,?)",
                (time.time(), satellite_id, anomaly_type, severity, description)
            )
        self.log_event('anomaly', satellite_id=satellite_id,
                       details=f'{anomaly_type}: {description}', severity=severity)

    def get_anomalies(self, limit: int = 50, unresolved_only: bool = False) -> List[dict]:
        query = "SELECT * FROM anomalies"
        if unresolved_only:
            query += " WHERE resolved=0"
        query += " ORDER BY timestamp DESC LIMIT ?"
        with self._conn() as conn:
            rows = conn.execute(query, (limit,)).fetchall()
            return [dict(r) for r in rows]

    # ─── User Management ──────────────────────────────────────────────────────────

    def log_key_exchange(self, satellite_id: str, key_id: str, direction: str):
        with self._conn() as conn:
            conn.execute(
                "INSERT INTO key_exchange_log (timestamp, satellite_id, key_id, direction) VALUES (?,?,?,?)",
                (time.time(), satellite_id, key_id, direction)
            )

 # ─── Firmware Updates ───────────────────────────────────────────────────────────

    def log_firmware_update(self, satellite_id: str, version: str,
                             sha256_hash: str, applied_by: str, success: bool):
        with self._conn() as conn:
            conn.execute(
                "INSERT INTO firmware_updates (timestamp, satellite_id, version, sha256_hash, applied_by, success) VALUES (?,?,?,?,?,?)",
                (time.time(), satellite_id, version, sha256_hash, applied_by, int(success))
            )

 # ─── ─────────────────────────────────────────────────────────────

    def get_stats(self) -> Dict[str, Any]:
        with self._conn() as conn:
            return {
                'total_telemetry': conn.execute("SELECT COUNT(*) FROM telemetry").fetchone()[0],
                'total_events': conn.execute("SELECT COUNT(*) FROM event_log").fetchone()[0],
                'total_anomalies': conn.execute("SELECT COUNT(*) FROM anomalies WHERE resolved=0").fetchone()[0],
                'total_users': conn.execute("SELECT COUNT(*) FROM users WHERE is_active=1").fetchone()[0],
            }
