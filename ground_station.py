"""
ground_station.py - - TCP.

GroundStation = SERVER 9000.
 : + .
 : rate limit → → → Hamming → .
"""

import threading
import time
import json
import logging
from collections import deque
from typing import Optional, Callable, Dict

from protocol import MsgType, SatelliteState, ProtocolConfig
from crypto_utils import ECDHSession, DigitalSigner, AESEncryptor
from error_correction import HammingCodec
from database import Database, UserRole
from comm_server import CommServer

logger = logging.getLogger(__name__)


# ─── Rate Limiter (Sliding Window) ───────────────────────────────────────────────

class RateLimiter:
    """
    Sliding window rate limiter – DDoS protection.
    Limits message count in a sliding time window.
    """

    def __init__(self,
                 max_msgs: int = ProtocolConfig.RATE_LIMIT_MAX_MSGS,
                 window_sec: float = ProtocolConfig.RATE_LIMIT_WINDOW_SEC):
        self.max_msgs   = max_msgs
        self.window_sec = window_sec
        self._times     = deque()
        self._lock      = threading.Lock()
        self._blocked   = 0

    def allow(self) -> bool:
        now = time.time()
        with self._lock:
            while self._times and self._times[0] < now - self.window_sec:
                self._times.popleft()
            if len(self._times) >= self.max_msgs:
                self._blocked += 1
                return False
            self._times.append(now)
            return True

    @property
    def blocked_count(self) -> int:
        return self._blocked

    @property
    def current_rate(self) -> float:
        now = time.time()
        with self._lock:
            return len([t for t in self._times if t >= now - 1.0])


# ─── GroundStation ────────────────────────────────────────────────────────────────

class GroundStation:
    """
    Ground station – multi-client TCP server.
    Manages secure communications with satellites.
    """

    GS_ID   = 'GROUND'
    GS_PORT = 9000

    def __init__(self, database: Database,
                 satellite_public_key: Optional[bytes] = None,
                 host: str = '0.0.0.0',
                 port: int = None):
        # TCP server
        self._server = CommServer(host=host, port=port or self.GS_PORT)
        self._server.on_client_connected    = self._on_client_connected
        self._server.on_client_disconnected = self._on_client_disconnected
        self._server.on_message_received    = self._on_message_received

        self.db = database

 #
        self._signer       = DigitalSigner()
        self._hamming      = HammingCodec()

 # DH + AES per satellite
        self._sat_ecdh:      Dict[str, ECDHSession]  = {}
        self._sat_encryptor: Dict[str, AESEncryptor] = {}

 # : sat_id → public_key ( )
        self._sat_pub_keys: Dict[str, bytes] = {}
        if satellite_public_key:
 # - 
            self._sat_pub_keys['SAT-001'] = satellite_public_key

 # : satellite_id → client_id ()
        self._sat_to_client: Dict[str, str] = {}
        self._client_to_sat: Dict[str, str] = {}
        self._map_lock = threading.Lock()

        # Rate limiting per client
        self._rate_limiters: Dict[str, RateLimiter] = {}
        self._gs_rate_limiter = RateLimiter()

 #
        self._last_telemetry: Optional[dict] = None
        self._satellite_state = SatelliteState.SLEEPING
        self._last_downlink   = time.time()
        self._connected       = False
        self._seq             = 0
        self._seq_lock        = threading.Lock()

 #
        self._image_buffers: Dict[str, dict] = {}

 # callback -GUI
        self._event_callback: Optional[Callable] = None

        logger.info(f"[{self.GS_ID}] Ground station initialised. Public key: {self._signer.public_key_bytes.hex()[:16]}...")

 # ─── / ───────────────────────────────────────────────────────────

    def start(self):
        self._server.start()

    def stop(self):
        self._server.stop()

    # ─── Properties ──────────────────────────────────────────────────────────────

    @property
    def public_key_bytes(self) -> bytes:
        return self._signer.public_key_bytes

    def set_satellite_public_key(self, key: bytes, sat_id: str = 'SAT-001'):
        """Register satellite public key (supports multiple satellites)."""
        self._sat_pub_keys[sat_id] = key

    def set_event_callback(self, cb: Callable):
        self._event_callback = cb

    def _emit(self, event: str, data: dict):
        if self._event_callback:
            try:
                self._event_callback(event, data)
            except Exception:
                pass

 # ─── Callbacks -CommServer ──────────────────────────────────────────────────

    def _on_client_connected(self, client_id: str, addr: tuple):
        logger.info(f"[{self.GS_ID}] New client: {client_id} from {addr}")
        with self._map_lock:
            self._rate_limiters[client_id] = RateLimiter()

    def _on_client_disconnected(self, client_id: str):
        logger.info(f"[{self.GS_ID}] Client disconnected: {client_id}")
        with self._map_lock:
            sat_id = self._client_to_sat.pop(client_id, None)
            if sat_id:
                self._sat_to_client.pop(sat_id, None)
                self._connected = False
        self._emit('satellite_disconnected', {'client_id': client_id})

    def _on_message_received(self, client_id: str, envelope: dict):
        """Called by CommServer when a message arrives from any client."""
        # Rate limiting
        with self._map_lock:
            rl = self._rate_limiters.get(client_id)
        if rl and not rl.allow():
            logger.warning(f"[{self.GS_ID}] RATE LIMIT! client={client_id} blocked={rl.blocked_count}")
            self.db.log_event('rate_limit', satellite_id=client_id,
                              details=f'DDOS protection: {rl.blocked_count} messages blocked',
                              severity='warning')
            self._emit('rate_limit', {'client_id': client_id})
            return

 #
        sender       = envelope.get('sender', client_id)
        msg_type_val = envelope.get('type', -1)

 #
        if sender.startswith('SAT'):
            with self._map_lock:
                self._sat_to_client[sender] = client_id
                self._client_to_sat[client_id] = sender

 # : AES_decrypt → ham_decode → raw JSON bytes
 # raw ( raw )
        decoded_raw = self._decrypt_envelope(envelope, sender)
        if decoded_raw is None:
            return

 # ( )
        sat_pub = self._sat_pub_keys.get(sender)
        if sat_pub and sender.startswith('SAT'):
            sig_hex = envelope.get('sig', '')
            seq     = envelope.get('seq', 0)
            if sig_hex:
                try:
                    sign_data = (sender + self.GS_ID + str(seq) + str(msg_type_val)).encode() + decoded_raw
                    if not DigitalSigner.verify_with_public_bytes(
                            sat_pub, bytes.fromhex(sig_hex), sign_data):
                        logger.warning(f"[{self.GS_ID}] Invalid signature from {sender}!")
                        self.db.log_event('invalid_signature', satellite_id=sender,
                                          details='Invalid signature', severity='critical')
                        self._emit('invalid_signature', {'satellite': sender})
                        return
                except Exception as e:
                    logger.error(f"[{self.GS_ID}] Signature verification error: {e}")

        # parse JSON
        try:
            payload = json.loads(decoded_raw.decode('utf-8'))
        except Exception as e:
            logger.error(f"[{self.GS_ID}] JSON parse error: {e}")
            return

        self._last_downlink = time.time()
        self._connected     = True

 #
        try:
            msg_type = MsgType(msg_type_val)
        except ValueError:
            return

        if   msg_type == MsgType.TELEMETRY:         self._handle_telemetry(sender, payload)
        elif msg_type == MsgType.KEY_EXCHANGE_INIT:  self._handle_key_init(sender, client_id, payload)
        elif msg_type == MsgType.COMMAND_ACK:        self._handle_cmd_ack(sender, payload)
        elif msg_type == MsgType.HEARTBEAT:          self._handle_heartbeat(sender, payload)
        elif msg_type == MsgType.DISTRESS:           self._handle_distress(sender, payload)
        elif msg_type == MsgType.FIRMWARE_ACK:       self._handle_firmware_ack(sender, payload)
        elif msg_type == MsgType.IMAGE_CHUNK:        self._handle_image_chunk(sender, payload)

    def _decrypt_envelope(self, envelope: dict, sender: str) -> Optional[bytes]:
        """
        SAT → GS decryption:
          data_hex → AES_decrypt → ham_decode+correct → raw JSON bytes
        Returns raw bytes (before JSON parse) for signature verification.
        """
        try:
            data_hex = envelope.get('data', '')
            raw      = bytes.fromhex(data_hex)

            enc = self._sat_encryptor.get(sender)
            if envelope.get('encrypted') and enc:
                nonce = bytes.fromhex(envelope['nonce'])
                raw   = enc.decrypt(nonce, raw)
                if raw is None:
                    logger.warning(f"[{self.GS_ID}] AES decryption failed from {sender}")
                    return None

            # Hamming decode + error correction
            decoded, stats = self._hamming.decode(raw)
            if stats.corrected_bits:
                logger.info(f"[{self.GS_ID}] Hamming corrected {stats.corrected_bits} bits")

            return decoded  # raw JSON bytes
        except Exception as e:
            logger.error(f"[{self.GS_ID}] Decoding error: {e}")
            return None

 # ─── ──────────────────────────────────────────────────────

    def _handle_telemetry(self, sat_id: str, payload: dict):
        self.db.save_telemetry(sat_id, payload)
        self._last_telemetry  = payload
        self._satellite_state = SatelliteState(payload.get('state', 0))
        logger.debug(f"[{self.GS_ID}] Telemetry: batt={payload.get('battery_percent')}%")
        self._emit('telemetry', payload)

    def _handle_key_init(self, sat_id: str, client_id: str, payload: dict):
        """Handle ECDH key exchange request from satellite."""
        try:
            peer_pub = bytes.fromhex(payload['pub_key'])
            key_id   = payload.get('key_id', 'unknown')

            ecdh = ECDHSession()
            session_key = ecdh.compute_shared_key(peer_pub)
            self._sat_ecdh[sat_id] = ecdh

            if sat_id in self._sat_encryptor:
                self._sat_encryptor[sat_id].update_key(session_key)
            else:
                self._sat_encryptor[sat_id] = AESEncryptor(session_key)

 #
            self._send_to_sat(sat_id, MsgType.KEY_EXCHANGE_RESP, {
                'pub_key': ecdh.public_key_bytes.hex(),
                'key_id':  key_id,
            })
            self.db.log_key_exchange(sat_id, key_id, 'ground_response')
            logger.info(f"[{self.GS_ID}] ECDH complete with {sat_id}")
            self._emit('key_exchanged', {'satellite': sat_id, 'key_id': key_id})
        except Exception as e:
            logger.error(f"[{self.GS_ID}] Key exchange error: {e}")

    def _handle_cmd_ack(self, sat_id: str, payload: dict):
        cmd = payload.get('command', '?')
        status = payload.get('status', '?')
        logger.info(f"[{self.GS_ID}] ACK: {cmd} → {status}")
        self.db.log_event('command_ack', satellite_id=sat_id, details=f'{cmd}: {status}')
        self._emit('command_ack', payload)

    def _handle_heartbeat(self, sat_id: str, payload: dict):
        self._satellite_state = SatelliteState(payload.get('state', 0))
        self._emit('heartbeat', {'satellite': sat_id})

    def _handle_distress(self, sat_id: str, payload: dict):
        msg = f"Distress signal from {sat_id}: {payload.get('reason')}"
        logger.critical(f"[{self.GS_ID}] {msg}")
        self.db.log_event('distress', satellite_id=sat_id, details=msg, severity='critical')
        self.db.save_anomaly(sat_id, 'distress_signal', 'critical', msg)
        self._emit('distress', payload)

    def _handle_image_chunk(self, sat_id: str, payload: dict):
        import base64
        idx = payload.get('chunk_index')
        tot = payload.get('total_chunks')
        b64 = payload.get('data_b64', '')

        if sat_id not in self._image_buffers:
            self._image_buffers[sat_id] = {}

        self._image_buffers[sat_id][idx] = b64
        logger.info(f"[{self.GS_ID}] Received image chunk {idx + 1}/{tot} from {sat_id}")

        if len(self._image_buffers[sat_id]) == tot:
            complete_b64 = "".join(self._image_buffers[sat_id][i] for i in range(tot))
            img_bytes    = base64.b64decode(complete_b64)
            logger.info(f"[{self.GS_ID}] Complete image received from {sat_id}!")
            self._emit('image_received', {'satellite': sat_id, 'image_bytes': img_bytes})
            del self._image_buffers[sat_id]

    def _handle_firmware_ack(self, sat_id: str, payload: dict):
        status  = payload.get('status', '?')
        version = payload.get('version', '?')
        self.db.log_event('firmware_ack', satellite_id=sat_id,
                          details=f'Firmware {version}: {status}')
        self._emit('firmware_ack', payload)

 # ─── ───────────────────────────────────────────────────────────

    def _send_to_sat(self, sat_id: str, msg_type: MsgType, payload: dict):
        """Send message to a satellite via its socket."""
        if not self._gs_rate_limiter.allow():
            logger.warning(f"[{self.GS_ID}] Self rate limit")
            return

        with self._seq_lock:
            self._seq += 1
            seq = self._seq

        raw = json.dumps(payload, ensure_ascii=False).encode('utf-8')

        # Hamming
        ham = self._hamming.encode(raw)

 #
        enc = self._sat_encryptor.get(sat_id)
        nonce_hex, data_hex, is_enc = '', '', False
        if enc:
            nonce, ct = enc.encrypt(ham)
            nonce_hex = nonce.hex()
            data_hex  = ct.hex()
            is_enc    = True
        else:
            data_hex = ham.hex()

 #
        sign_data = (self.GS_ID + sat_id + str(seq) + str(int(msg_type))).encode() + raw
        signature = self._signer.sign(sign_data)

        envelope = {
            'type':      int(msg_type),
            'sender':    self.GS_ID,
            'receiver':  sat_id,
            'seq':       seq,
            'ts':        time.time(),
            'nonce':     nonce_hex,
            'data':      data_hex,
            'sig':       signature.hex(),
            'encrypted': is_enc,
        }

        with self._map_lock:
            client_id = self._sat_to_client.get(sat_id)

        if client_id:
            self._server.send_to(client_id, envelope)
        else:
            logger.warning(f"[{self.GS_ID}] {sat_id} not connected")

 # ─── API ──────────────────────────────────────────────────────────────

    def send_command(self, command: str, params: Optional[dict] = None,
                     username: str = 'system', sat_id: str = 'SAT-001') -> bool:
        # Check reachability before attempting to send
        with self._map_lock:
            reachable = sat_id in self._sat_to_client
        if not reachable:
            reason = f"'{sat_id}' is not connected (satellite may be out of range)"
            logger.warning(f"[{self.GS_ID}] Command '{command}' dropped — {reason}")
            self.db.log_event('command', username=username, satellite_id=sat_id,
                              details=f'DROPPED — {reason}: {command}', severity='warning')
            self._emit('command_failed', {'command': command, 'reason': reason})
            return False

        payload = {'command': command, 'ts': time.time()}
        if params:
            payload.update(params)
        self._send_to_sat(sat_id, MsgType.COMMAND, payload)
        self.db.log_event('command', username=username, satellite_id=sat_id,
                          details=f'Command: {command} | params: {params or {}}')
        self._emit('command_sent', {'command': command, 'by': username})
        logger.info(f"[{self.GS_ID}] Command sent: {command} by {username}")
        return True

    def send_firmware_update(self, firmware_bytes: bytes, version: str, username: str,
                             sat_id: str = 'SAT-001') -> bool:
        from crypto_utils import sha256_hex
        sha256 = sha256_hex(firmware_bytes)
        self._send_to_sat(sat_id, MsgType.FIRMWARE_UPDATE, {
            'version':       version,
            'firmware_data': firmware_bytes.hex(),
            'sha256':        sha256,
        })
        self.db.log_firmware_update(sat_id, version, sha256, username, False)
        self.db.log_event('firmware_update', username=username, satellite_id=sat_id,
                          details=f'Firmware update {version} (SHA256: {sha256[:16]}...)')
        return True

    def get_status(self) -> dict:
        return {
            'connected':        self._connected,
            'client_count':     self._server.client_count,
            'clients':          self._server.connected_clients,
            'satellite_state':  int(self._satellite_state),
            'last_downlink_ago': round(time.time() - self._last_downlink, 1),
            'rate_blocked':     self._gs_rate_limiter.blocked_count,
            'current_rate':     round(self._gs_rate_limiter.current_rate, 1),
            'encrypted':        len(self._sat_encryptor) > 0,
            'last_telemetry':   self._last_telemetry,
        }
