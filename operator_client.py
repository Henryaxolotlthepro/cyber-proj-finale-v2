"""
operator_client.py - GUI-side connector to the OperatorServer.

Connects to OperatorServer (default port 9100) over TCP.
Authenticates, caches the latest GS and satellite status, and forwards
all events to a registered callback — presenting the same interface that
gui_app.py previously expected from GroundStation + Satellite directly.

Usage (from gui_app.py / main.py):
    op = OperatorClient(host='127.0.0.1', port=9100)
    op.connect()                        # TCP connect (non-blocking recv loop starts)
    ok, info = op.authenticate(u, p)    # blocking, waits for auth_ok/fail
    op.set_event_callback(my_handler)   # (event: str, data: dict) -> None
    op.send_command('PING')
    status = op.get_status()            # dict matching GroundStation.get_status()
    sat    = op.get_sat_status()        # dict matching Satellite.get_status()
    op.disconnect()
"""

import json
import socket
import threading
import time
import logging
from typing import Optional, Callable, Tuple

logger = logging.getLogger(__name__)


class OperatorClient:
    """
    TCP client for OperatorServer.

    Thread-safety: the recv loop runs on a daemon thread; all shared state is
    protected by _lock.  Methods called from the Tkinter main thread are safe.
    """

    DEFAULT_PORT = 9100

    def __init__(self, host: str = '127.0.0.1', port: int = DEFAULT_PORT):
        self.host = host
        self.port = port

        self._sock:   Optional[socket.socket] = None
        self._running = False
        self._lock    = threading.Lock()

        # Auth handshake
        self._auth_event  = threading.Event()
        self._auth_ok:    bool         = False
        self._auth_info:  dict         = {}
        self._auth_reason: str         = ''

        # Cached status (updated from incoming status/event messages)
        self._gs_status: dict = {
            'connected':         False,
            'encrypted':         False,
            'last_telemetry':    None,
            'client_count':      0,
            'satellite_state':   0,
            'last_downlink_ago': 0.0,
            'rate_blocked':      0,
            'current_rate':      0.0,
        }
        self._sat_status: dict = {
            'in_range':     False,
            'state':        0,
            'orbit_number': 0,
        }

        # Single callback for ALL events (gs + sat_*), set by gui_app
        self._event_callback: Optional[Callable] = None

    # ── Connection lifecycle ───────────────────────────────────────────────────

    def connect(self):
        """Open TCP connection and start the background receive loop.
        Raises OSError / ConnectionRefusedError on failure — callers should
        catch and show a user-friendly message."""
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.settimeout(10)
        self._sock.connect((self.host, self.port))
        self._sock.settimeout(None)          # blocking recv from here on
        self._running = True
        t = threading.Thread(target=self._recv_loop, daemon=True,
                             name='OpClient-Recv')
        t.start()
        logger.info(f"[OperatorClient] Connected to {self.host}:{self.port}")

    def disconnect(self):
        self._running = False
        try:
            self._sock.close()
        except Exception:
            pass
        logger.info("[OperatorClient] Disconnected")

    # ── Authentication ─────────────────────────────────────────────────────────

    def authenticate(self, username: str, password: str,
                     timeout: float = 10.0) -> Tuple[bool, dict]:
        """
        Send auth message and block until auth_ok / auth_fail (or timeout).

        Returns (True, info_dict) on success where info_dict contains
        'username', 'role' (int), 'role_label'.
        Returns (False, {'reason': str}) on failure.
        """
        self._auth_event.clear()
        self._auth_ok     = False
        self._auth_info   = {}
        self._auth_reason = ''
        self._send({'type': 'auth', 'username': username, 'password': password})

        if self._auth_event.wait(timeout):
            if self._auth_ok:
                return True, self._auth_info
            return False, {'reason': self._auth_reason}
        return False, {'reason': 'Authentication timed out — is the server running?'}

    # ── Receive loop ───────────────────────────────────────────────────────────

    def _recv_loop(self):
        buf = b''
        try:
            while self._running:
                chunk = self._sock.recv(65536)
                if not chunk:
                    break
                buf += chunk
                while b'\n' in buf:
                    line, buf = buf.split(b'\n', 1)
                    line = line.strip()
                    if line:
                        try:
                            self._dispatch(json.loads(line.decode('utf-8')))
                        except Exception as e:
                            logger.debug(f"[OperatorClient] Parse error: {e}")
        except Exception as e:
            if self._running:
                logger.warning(f"[OperatorClient] Recv loop error: {e}")
        finally:
            self._running = False
            logger.info("[OperatorClient] Recv loop ended")
            # Notify GUI of disconnection via an event
            self._fire('server_disconnected', {'reason': 'Connection to server lost'})

    # ── Message dispatch ───────────────────────────────────────────────────────

    def _dispatch(self, msg: dict):
        mtype = msg.get('type')
        if   mtype == 'auth_ok':   self._on_auth_ok(msg)
        elif mtype == 'auth_fail': self._on_auth_fail(msg)
        elif mtype == 'status':    self._on_status(msg)
        elif mtype == 'event':     self._on_event(msg)
        elif mtype == 'error':
            logger.warning(f"[OperatorClient] Server error: {msg.get('msg')}")

    def _on_auth_ok(self, msg: dict):
        self._auth_ok   = True
        self._auth_info = msg
        logger.info(f"[OperatorClient] Auth OK: {msg.get('username')} [{msg.get('role_label')}]")
        self._auth_event.set()

    def _on_auth_fail(self, msg: dict):
        self._auth_ok     = False
        self._auth_reason = msg.get('reason', 'Unknown error')
        logger.warning(f"[OperatorClient] Auth failed: {self._auth_reason}")
        self._auth_event.set()

    def _on_status(self, msg: dict):
        gs  = msg.get('gs',  {})
        sat = msg.get('sat', {})
        with self._lock:
            self._gs_status.update(gs)
            self._sat_status.update(sat)

    def _on_event(self, msg: dict):
        event = msg.get('event', '')
        data  = dict(msg.get('data', {}))

        # Convert hex-encoded binary payloads back to bytes
        # (operator_server serialises bytes fields as key_hex / key_size pairs)
        for key in list(data.keys()):
            if key.endswith('_hex') and key[:-4] + '_size' in data:
                original_key = key[:-4]   # e.g. 'image_bytes'
                try:
                    data[original_key] = bytes.fromhex(data.pop(key))
                    data.pop(original_key + '_size', None)
                except Exception:
                    pass

        # Keep cached status in sync with live events
        with self._lock:
            if event == 'telemetry':
                self._gs_status['last_telemetry'] = data
                self._gs_status['connected']      = True
            elif event == 'key_exchanged':
                self._gs_status['encrypted']      = True
            elif event.startswith('sat_contact_established'):
                self._sat_status['in_range']      = True
                orbit = data.get('orbit')
                if orbit is not None:
                    self._sat_status['orbit_number'] = orbit
            elif event.startswith('sat_contact_lost'):
                self._sat_status['in_range']      = False
            elif event == 'sat_state_changed':
                state = data.get('state')
                if state is not None:
                    self._sat_status['state'] = state
            elif event == 'sat_orbit':
                orbit = data.get('orbit_number')
                if orbit is not None:
                    self._sat_status['orbit_number'] = orbit

        self._fire(event, data)

    # ── Event forwarding ───────────────────────────────────────────────────────

    def _fire(self, event: str, data: dict):
        cb = self._event_callback
        if cb:
            try:
                cb(event, data)
            except Exception as e:
                logger.debug(f"[OperatorClient] Callback error for '{event}': {e}")

    # ── Public API (matches GroundStation + Satellite interface for gui_app) ───

    def set_event_callback(self, cb: Callable):
        """Register the single event callback (receives ALL gs + sat events)."""
        self._event_callback = cb

    def get_status(self) -> dict:
        """Return a snapshot of the GS status dict (same schema as GroundStation.get_status)."""
        with self._lock:
            return dict(self._gs_status)

    def get_sat_status(self) -> dict:
        """Return a snapshot of the satellite status dict (same schema as Satellite.get_status)."""
        with self._lock:
            return dict(self._sat_status)

    def send_command(self, command: str, params: dict = None,
                     username: str = 'system', sat_id: str = 'SAT-001'):
        """Send a command to the satellite via the server."""
        self._send({'type': 'command', 'cmd': command, 'params': params or {}})

    def send_firmware_update(self, firmware_bytes: bytes, version: str,
                             username: str = 'system'):
        """Upload firmware bytes to the server for OTA delivery."""
        self._send({'type': 'firmware',
                    'data_hex': firmware_bytes.hex(),
                    'version':  version})

    def request_status(self):
        """Ask the server for an immediate status snapshot."""
        self._send({'type': 'get_status'})

    # ── Transport ──────────────────────────────────────────────────────────────

    def _send(self, msg: dict):
        payload = (json.dumps(msg, default=str) + '\n').encode('utf-8')
        try:
            self._sock.sendall(payload)
        except Exception as e:
            logger.error(f"[OperatorClient] Send error: {e}")

    # ── Properties ─────────────────────────────────────────────────────────────

    @property
    def is_connected(self) -> bool:
        return self._running

    @property
    def server_port(self) -> int:
        return self.port
