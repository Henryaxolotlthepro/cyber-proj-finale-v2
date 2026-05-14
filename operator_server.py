"""
operator_server.py - Multi-user operator terminal server.

Multiple GUI clients connect here, authenticate, and share ONE satellite.

Protocol: newline-delimited JSON over TCP (port 9100 by default).

Client → Server messages:
  {"type": "auth",     "username": "...", "password": "..."}
  {"type": "command",  "cmd": "PING",     "params": {}}
  {"type": "firmware", "data_hex": "...", "version": "1.0"}

Server → Client messages:
  {"type": "auth_ok",   "username": "...", "role": 3, "role_label": "Admin"}
  {"type": "auth_fail", "reason": "..."}
  {"type": "status",    "gs": {...}, "sat": {...}}
  {"type": "event",     "event": "telemetry", "data": {...}}
"""

import json
import socket
import threading
import time
import logging
from typing import Dict, Optional

logger = logging.getLogger(__name__)


class OperatorServer:
    """
    Wraps the GroundStation and Satellite, exposing a TCP server that
    any number of authenticated GUI clients can connect to simultaneously.
    All clients receive the same real-time event stream and share one satellite.
    """

    DEFAULT_PORT = 9100

    def __init__(self, database, ground_station, satellite, port: int = DEFAULT_PORT):
        self.db   = database
        self.gs   = ground_station
        self.sat  = satellite
        self.port = port

        # client_id -> {socket, user, lock}
        self._clients: Dict[str, dict] = {}
        self._clients_lock = threading.Lock()
        self._running      = False
        self._server_sock: Optional[socket.socket] = None

        # Hook into GS and satellite events
        self.gs.set_event_callback(self._on_gs_event)
        self.sat.set_event_callback(self._on_sat_event)

    # ── Lifecycle ────────────────────────────────────────────────────────────

    def start(self):
        self._running     = True
        self._server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._server_sock.bind(('0.0.0.0', self.port))
        self._server_sock.listen(20)
        threading.Thread(target=self._accept_loop, daemon=True,
                         name="OpServer-Accept").start()
        threading.Thread(target=self._status_push_loop, daemon=True,
                         name="OpServer-StatusPush").start()
        logger.info(f"[OperatorServer] Listening on port {self.port}")

    def stop(self):
        self._running = False
        try:
            self._server_sock.close()
        except Exception:
            pass

    # ── Accept / handle clients ───────────────────────────────────────────────

    def _accept_loop(self):
        while self._running:
            try:
                conn, addr = self._server_sock.accept()
                cid = f"{addr[0]}:{addr[1]}"
                with self._clients_lock:
                    self._clients[cid] = {
                        'socket': conn,
                        'addr':   addr,
                        'user':   None,
                        'lock':   threading.Lock(),
                    }
                threading.Thread(target=self._handle_client, args=(cid, conn),
                                 daemon=True, name=f"OpClient-{cid}").start()
                logger.info(f"[OperatorServer] Client connected: {cid}")
            except Exception:
                break

    def _handle_client(self, cid: str, conn: socket.socket):
        buf = b''
        try:
            while self._running:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                buf += chunk
                while b'\n' in buf:
                    line, buf = buf.split(b'\n', 1)
                    line = line.strip()
                    if line:
                        try:
                            self._process(cid, json.loads(line.decode('utf-8')))
                        except Exception as e:
                            logger.debug(f"[OperatorServer] Parse error from {cid}: {e}")
        except Exception as e:
            logger.debug(f"[OperatorServer] Client {cid} error: {e}")
        finally:
            with self._clients_lock:
                self._clients.pop(cid, None)
            try:
                conn.close()
            except Exception:
                pass
            logger.info(f"[OperatorServer] Client disconnected: {cid}")

    # ── Message routing ───────────────────────────────────────────────────────

    def _process(self, cid: str, msg: dict):
        mtype = msg.get('type')
        if   mtype == 'auth':     self._do_auth(cid, msg)
        elif mtype == 'command':  self._do_command(cid, msg)
        elif mtype == 'firmware': self._do_firmware(cid, msg)
        elif mtype == 'get_status':
            self._send_to(cid, self._build_status_msg())

    def _do_auth(self, cid: str, msg: dict):
        user = self.db.verify_user(msg.get('username', ''), msg.get('password', ''))
        if user:
            with self._clients_lock:
                if cid in self._clients:
                    self._clients[cid]['user'] = user
            self._send_to(cid, {
                'type':       'auth_ok',
                'username':   user.username,
                'role':       int(user.role),
                'role_label': user.role.label,
            })
            # Send an immediate status snapshot so the GUI has data before the first event
            self._send_to(cid, self._build_status_msg())
            logger.info(f"[OperatorServer] Authenticated: {user.username} "
                        f"({user.role.label}) from {cid}")
        else:
            self._send_to(cid, {'type': 'auth_fail',
                                 'reason': 'Invalid username or password'})

    def _do_command(self, cid: str, msg: dict):
        user = self._get_user(cid)
        if not user:
            self._send_to(cid, {'type': 'error', 'msg': 'Not authenticated'})
            return
        self.gs.send_command(msg.get('cmd', ''), msg.get('params') or None,
                             username=user.username)

    def _do_firmware(self, cid: str, msg: dict):
        user = self._get_user(cid)
        if not user:
            return
        try:
            fw = bytes.fromhex(msg.get('data_hex', ''))
            self.gs.send_firmware_update(fw, msg.get('version', '?'), user.username)
        except Exception as e:
            self._send_to(cid, {'type': 'error', 'msg': str(e)})

    # ── Event forwarding ──────────────────────────────────────────────────────

    def _on_gs_event(self, event: str, data: dict):
        # Serialise image bytes to hex so JSON can carry them
        safe = {}
        for k, v in data.items():
            if isinstance(v, (bytes, bytearray)):
                safe[k + '_hex']  = v.hex()
                safe[k + '_size'] = len(v)
            else:
                safe[k] = v
        self._broadcast({'type': 'event', 'event': event, 'data': safe})

    def _on_sat_event(self, event: str, data: dict):
        self._broadcast({'type': 'event', 'event': 'sat_' + event, 'data': data})

    # ── Status push ───────────────────────────────────────────────────────────

    def _status_push_loop(self):
        """Push a status snapshot to all clients every 2 seconds."""
        while self._running:
            time.sleep(2)
            try:
                msg = self._build_status_msg()
                self._broadcast(msg, authenticated_only=True)
            except Exception:
                pass

    def _build_status_msg(self) -> dict:
        return {
            'type': 'status',
            'gs':   self.gs.get_status(),
            'sat':  self.sat.get_status(),
        }

    # ── Transport helpers ─────────────────────────────────────────────────────

    def _broadcast(self, msg: dict, authenticated_only: bool = True):
        payload = (json.dumps(msg, default=str) + '\n').encode('utf-8')
        dead = []
        with self._clients_lock:
            clients = list(self._clients.items())
        for cid, client in clients:
            if authenticated_only and not client.get('user'):
                continue
            try:
                with client['lock']:
                    client['socket'].sendall(payload)
            except Exception:
                dead.append(cid)
        for cid in dead:
            with self._clients_lock:
                self._clients.pop(cid, None)

    def _send_to(self, cid: str, msg: dict):
        with self._clients_lock:
            client = self._clients.get(cid)
        if not client:
            return
        payload = (json.dumps(msg, default=str) + '\n').encode('utf-8')
        try:
            with client['lock']:
                client['socket'].sendall(payload)
        except Exception:
            pass

    def _get_user(self, cid: str):
        with self._clients_lock:
            client = self._clients.get(cid)
        return client['user'] if client else None
