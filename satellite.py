"""
satellite.py - .

 Transmitting (SAT → GS):
 raw (JSON) → ham_encode → corrupt () → AES_encrypt → sign(raw) → 

 (GS → SAT):
 → AES_decrypt → ham_decode+ → verify_sign(decoded) → json_parse
"""

import threading, time, math, random, json, logging
from typing import Optional, Callable

from protocol import MsgType, SatelliteState, TelemetryData, ProtocolConfig
from crypto_utils import ECDHSession, DigitalSigner, AESEncryptor
from error_correction import HammingCodec, CosmicRadiationSimulator
from comm_server import CommClient

logger = logging.getLogger(__name__)


class Satellite(threading.Thread):
    SAT_ID  = "SAT-001"
    GS_HOST = '127.0.0.1'
    GS_PORT = 9000

    def __init__(self, ground_public_key: Optional[bytes] = None):
        super().__init__(daemon=True, name="SatelliteThread")

        self._client = CommClient(self.GS_HOST, self.GS_PORT, self.SAT_ID)
        self._client.on_message      = self._handle_message
        self._client.on_connected    = self._on_connected
        self._client.on_disconnected = self._on_disconnected

        self._signer    = DigitalSigner()
        self._ecdh      = ECDHSession()
        self._encryptor: Optional[AESEncryptor] = None
        self._ground_pub_key: Optional[bytes] = ground_public_key

        self._hamming   = HammingCodec()
        self._radiation = CosmicRadiationSimulator(ProtocolConfig.BIT_FLIP_PROBABILITY)

        self._state      = SatelliteState.SLEEPING
        self._state_lock = threading.Lock()

 #
        self._orbit_number  = 0
        self._orbit_start   = time.time()
        self._in_range      = False
        self._contact_start = 0.0

 #
        self._temperature   = 20.0
        self._battery_v     = 8.4
        self._battery_pct   = 85.0      # start at 85% so drain is visible
        self._solar_ma      = 650.0
        self._altitude_km   = 550.0
        self._velocity_kmps = 7.6
        self._cpu_temp      = 38.0
        self._memory_pct    = 18.0
        self._signal_dbm    = -80.0
        self._error_count   = 0

        self._last_contact_time = time.time()
        self._distress_sent     = False
        self._stored_messages   = []
        self._stored_lock       = threading.Lock()

        self._seq      = 0
        self._seq_lock = threading.Lock()

        self._last_key_exchange = 0.0
        self._last_telemetry    = 0.0
        self._last_heartbeat    = 0.0

        self._event_callback: Optional[Callable] = None
        self._running = True
        logger.info(f"[{self.SAT_ID}] Satellite initialised. Ed25519 pub: {self._signer.public_key_bytes.hex()[:16]}...")

    # ─── Properties ──────────────────────────────────────────────────────────

    @property
    def public_key_bytes(self) -> bytes:
        return self._signer.public_key_bytes

    @property
    def state(self) -> SatelliteState:
        return self._state

    @property
    def in_range(self) -> bool:
        return self._in_range

    def set_event_callback(self, cb: Callable):
        self._event_callback = cb

    def _emit(self, event: str, data: dict):
        if self._event_callback:
            try: self._event_callback(event, data)
            except Exception: pass

    def stop(self):
        self._running = False
        self._client.stop()

 # ─── ─────────────────────────────────────────────────────────

    def run(self):
        self._client.start()
        logger.info(f"[{self.SAT_ID}] Starting")

        while self._running:
            now = time.time()
            self._update_orbit(now)
            self._update_physics(now)
            self._check_distress(now)

            if self._in_range and self._client.is_connected:
                if now - self._last_key_exchange > ProtocolConfig.KEY_EXCHANGE_INTERVAL_SEC:
                    self._initiate_key_exchange()
                self._flush_stored()
                if now - self._last_telemetry > ProtocolConfig.TELEMETRY_INTERVAL_SEC:
                    self._send_telemetry()
                    self._last_telemetry = now
                if now - self._last_heartbeat > ProtocolConfig.HEARTBEAT_INTERVAL_SEC:
                    self._send_heartbeat()
                    self._last_heartbeat = now
            else:
 # OUT_OF_RANGE - 
                if now - self._last_telemetry > ProtocolConfig.TELEMETRY_INTERVAL_SEC:
                    telem = self._build_telemetry()
                    with self._stored_lock:
                        self._stored_messages.append({'type': 'telemetry', 'data': telem.to_dict()})
                        if len(self._stored_messages) > ProtocolConfig.MAX_QUEUE_SIZE:
                            self._stored_messages.pop(0)
                    self._last_telemetry = now

            time.sleep(1.0)

 # ─── ───────────────────────────────────────────────────────────────

    def _update_orbit(self, now: float):
        elapsed = now - self._orbit_start
        if elapsed >= ProtocolConfig.ORBIT_PERIOD_SEC:
            self._orbit_start = now
            self._orbit_number += 1
            elapsed = 0.0

        was_in_range   = self._in_range
        self._in_range = elapsed < ProtocolConfig.CONTACT_WINDOW_SEC

        if self._in_range and not was_in_range:
            self._contact_start     = now
            self._last_contact_time = now
            self._distress_sent     = False
            self._last_key_exchange = 0  # force immediate DH on re-entry
            self._set_state(SatelliteState.RECEIVING_COMMANDS)
            logger.info(f"[{self.SAT_ID}] Entered range (orbit #{self._orbit_number})")
            self._emit('contact_established', {'orbit': self._orbit_number})
        elif not self._in_range and was_in_range:
            self._set_state(SatelliteState.SLEEPING)
            logger.info(f"[{self.SAT_ID}] Left range")
            self._emit('contact_lost', {})

        phase = (elapsed / ProtocolConfig.ORBIT_PERIOD_SEC) * 2 * math.pi
        self._altitude_km = 550.0 + 30.0 * math.sin(phase)

    def _update_physics(self, now: float):
        phase = (now % ProtocolConfig.ORBIT_PERIOD_SEC) / ProtocolConfig.ORBIT_PERIOD_SEC

        # Temperature: cold on dark side (~-20°C), hot on sun-facing side (~65°C)
        self._temperature = -20.0 + 85.0 * math.sin(phase * math.pi) + random.gauss(0, 1.5)

        # Solar current: strong during sunlit half of orbit, near zero in eclipse
        sunlit = phase < 0.82
        if sunlit:
            sun_factor = math.sin(phase / 0.82 * math.pi)
            self._solar_ma = max(0.0, 900.0 * sun_factor + random.gauss(0, 25))
            self._battery_pct = min(100.0, self._battery_pct + 0.08)
        else:
            self._solar_ma = max(0.0, random.gauss(8, 4))
            self._battery_pct = max(0.0, self._battery_pct - 0.04)

        self._battery_v = 6.0 + (self._battery_pct / 100.0) * 2.4

        # CPU temperature: rises with active state, cools in sleep
        cpu_targets = {
            SatelliteState.SLEEPING:            36.0,
            SatelliteState.RECEIVING_COMMANDS:  52.0,
            SatelliteState.TRANSMITTING:        58.0,
            SatelliteState.UPDATING:            65.0,
            SatelliteState.REPORTING_PROBLEM:   60.0,
            SatelliteState.OUT_OF_RANGE:        36.0,
        }
        target_cpu = cpu_targets.get(self._state, 40.0)
        self._cpu_temp += (target_cpu - self._cpu_temp) * 0.15 + random.gauss(0, 0.8)

        # Memory usage: higher when processing commands or transmitting
        mem_targets = {
            SatelliteState.SLEEPING:            14.0,
            SatelliteState.RECEIVING_COMMANDS:  38.0,
            SatelliteState.TRANSMITTING:        45.0,
            SatelliteState.UPDATING:            72.0,
            SatelliteState.REPORTING_PROBLEM:   50.0,
            SatelliteState.OUT_OF_RANGE:        14.0,
        }
        target_mem = mem_targets.get(self._state, 20.0)
        self._memory_pct += (target_mem - self._memory_pct) * 0.1 + random.gauss(0, 1.0)
        self._memory_pct = max(5.0, min(95.0, self._memory_pct))

        # Signal strength: better when in range and near pass centre
        if self._in_range:
            elapsed = now - self._orbit_start
            pass_fraction = elapsed / ProtocolConfig.CONTACT_WINDOW_SEC
            # strongest at mid-pass (~-68 dBm), weakest at edges (~-92 dBm)
            self._signal_dbm = -68.0 - 24.0 * (2 * pass_fraction - 1) ** 2 + random.gauss(0, 2)
        else:
            self._signal_dbm = -105.0 + random.gauss(0, 3)

        # Velocity: small Keplerian variation
        self._velocity_kmps = 7.6 + 0.15 * math.cos(phase * 2 * math.pi) + random.gauss(0, 0.005)

        if random.random() < 0.001:
            self._error_count += 1
        if self._battery_pct < 15:
            self._set_state(SatelliteState.REPORTING_PROBLEM)

    def _build_telemetry(self) -> TelemetryData:
        return TelemetryData(
            timestamp=time.time(),
            temperature_celsius=round(self._temperature, 2),
            battery_voltage=round(self._battery_v, 3),
            battery_percent=round(self._battery_pct, 1),
            solar_current_ma=round(self._solar_ma, 1),
            altitude_km=round(self._altitude_km, 2),
            velocity_kmps=round(self._velocity_kmps, 3),
            signal_strength_dbm=round(self._signal_dbm, 1),
            cpu_temp_celsius=round(self._cpu_temp, 1),
            memory_usage_percent=round(self._memory_pct, 1),
            error_count=self._error_count,
            orbit_number=self._orbit_number,
            state=self._state,
        )

 # ─── : raw → ham_encode → corrupt → AES → sign(raw) → ──────────
    #
 # :
 # 1. ham_encode(raw): 
 # 2. corrupt(ham): Transmitting
 # 3. AES_encrypt(corrupted_ham): 
 # 4. sign(raw): ( encoding)
 # : AES_decrypt → ham_decode+ → verify_sign(decoded=raw) → json

    def _send_msg(self, msg_type: MsgType, payload: dict):
        with self._seq_lock:
            self._seq += 1
            seq = self._seq

        raw = json.dumps(payload, ensure_ascii=False).encode('utf-8')

 # 1: Hamming encode
        ham_encoded = self._hamming.encode(raw)

 # 2: ( Transmitting)
        corrupted, flips = self._radiation.corrupt(ham_encoded)
        if flips:
            logger.debug(f"[{self.SAT_ID}] Radiation: {flips} bits flipped")

 # 3: AES-256-GCM ( )
        nonce_hex, data_hex, is_enc = '', '', False
        if self._encryptor:
            nonce, ct = self._encryptor.encrypt(corrupted)
            nonce_hex = nonce.hex()
            data_hex  = ct.hex()
            is_enc    = True
        else:
            data_hex = corrupted.hex()

 # 4: (raw)
        sign_data = (self.SAT_ID + 'GROUND' + str(seq) + str(int(msg_type))).encode() + raw
        signature = self._signer.sign(sign_data)

        envelope = {
            'type':      int(msg_type),
            'sender':    self.SAT_ID,
            'receiver':  'GROUND',
            'seq':       seq,
            'ts':        time.time(),
            'nonce':     nonce_hex,
            'data':      data_hex,      # AES_encrypt(ham_encode(raw) + radiation)
            'sig':       signature.hex(),  # sign(raw)
            'encrypted': is_enc,
        }
        self._client.send(envelope)

 # ─── : AES_decrypt → ham_decode → verify_sign → json ────────────────

    def _handle_message(self, envelope: dict):
        """Decode incoming envelope: AES_decrypt → ham_decode+correct → raw bytes."""
        try:
            msg_type = MsgType(envelope.get('type', -1))
        except ValueError:
            return

 # + Hamming
        decoded_raw = self._decode_envelope(envelope)
        if decoded_raw is None:
            return

 #
        if self._ground_pub_key:
            sig_hex = envelope.get('sig', '')
            seq     = envelope.get('seq', 0)
            sender  = envelope.get('sender', 'GROUND')
            mt      = envelope.get('type', 0)
            if sig_hex:
                sign_data = (sender + self.SAT_ID + str(seq) + str(mt)).encode() + decoded_raw
                if not DigitalSigner.verify_with_public_bytes(
                        self._ground_pub_key, bytes.fromhex(sig_hex), sign_data):
                    logger.warning(f"[{self.SAT_ID}] Invalid signature!")
                    self._error_count += 1
                    return

        try:
            payload = json.loads(decoded_raw.decode('utf-8'))
        except Exception:
            return

        self._last_contact_time = time.time()

        if msg_type == MsgType.KEY_EXCHANGE_RESP:  self._handle_key_resp(payload)
        elif msg_type == MsgType.COMMAND:           self._handle_command(payload)
        elif msg_type == MsgType.FIRMWARE_UPDATE:   self._handle_firmware(payload)

    def _decode_envelope(self, envelope: dict) -> Optional[bytes]:
        """
 (GS → SAT):
 AES_decrypt(data) → ham_data → ham_decode+ → raw
        """
        try:
            data_hex = envelope.get('data', '')
            raw      = bytes.fromhex(data_hex)

 # AES 
            if envelope.get('encrypted') and self._encryptor:
                nonce = bytes.fromhex(envelope['nonce'])
                raw   = self._encryptor.decrypt(nonce, raw)
                if raw is None:
                    logger.warning(f"[{self.SAT_ID}] AES decryption failed")
                    return None

            # Hamming decode + error correction
            decoded, stats = self._hamming.decode(raw)
            if stats.corrected_bits:
                logger.info(f"[{self.SAT_ID}] Hamming corrected {stats.corrected_bits} bits")
            if stats.uncorrectable:
                logger.warning(f"[{self.SAT_ID}] {stats.uncorrectable} uncorrectable errors")

            return decoded
        except Exception as e:
            logger.error(f"[{self.SAT_ID}] Decoding error: {e}")
            return None

    # ─── ECDH ────────────────────────────────────────────────────────────────

    def _initiate_key_exchange(self):
        self._ecdh = ECDHSession()
 # - ECDH_INIT 
        self._last_key_exchange = time.time()
        self._send_msg(MsgType.KEY_EXCHANGE_INIT, {
            'pub_key': self._ecdh.public_key_bytes.hex(),
            'key_id':  self._ecdh.key_id,
        })
        logger.info(f"[{self.SAT_ID}] Sent ECDH init")

    def _handle_key_resp(self, payload: dict):
        try:
            peer_pub    = bytes.fromhex(payload['pub_key'])
            session_key = self._ecdh.compute_shared_key(peer_pub)
            if self._encryptor:
                self._encryptor.update_key(session_key)
            else:
                self._encryptor = AESEncryptor(session_key)
            self._last_key_exchange = time.time()
            logger.info(f"[{self.SAT_ID}] ECDH complete – AES-256-GCM active")
            self._emit('key_exchanged', {'key_id': payload.get('key_id', '')})
        except Exception as e:
            logger.error(f"[{self.SAT_ID}] ECDH error: {e}")

 # ─── ────────────────────────────────────────────────────────

    def _handle_command(self, payload: dict):
        cmd = payload.get('command', '')
        logger.info(f"[{self.SAT_ID}] Command: {cmd}")
        self._set_state(SatelliteState.RECEIVING_COMMANDS)
        ack = {'command': cmd, 'status': 'ok', 'ts': time.time()}

        if   cmd == 'PING':             pass
        elif cmd == 'SET_SLEEP_MODE':   self._set_state(SatelliteState.SLEEPING)
        elif cmd == 'WAKE_UP':          self._set_state(SatelliteState.RECEIVING_COMMANDS)
        elif cmd == 'REQUEST_TELEMETRY':self._send_telemetry()
        elif cmd == 'REBOOT':
            self._error_count = 0; self._memory_pct = 12.0
            ack['status'] = 'rebooting'
        elif cmd == 'EMERGENCY_SHUTDOWN':
            self._set_state(SatelliteState.SLEEPING)
            ack['status'] = 'shutdown'
        elif cmd == 'PRECISION_POINTING':
            lat = payload.get('lat', 0)
            lon = payload.get('lon', 0)
            logger.info(f"[{self.SAT_ID}] Pointing camera to {lat}, {lon}")
            self._set_state(SatelliteState.RECEIVING_COMMANDS)
            ack['status'] = 'pointing_and_capturing'
            threading.Thread(target=self._capture_and_send_image,
                             args=(lat, lon), daemon=True).start()
        else:
            ack['status'] = 'unknown'

        self._send_msg(MsgType.COMMAND_ACK, ack)
        self._emit('command_received', {'command': cmd})

    def _capture_and_send_image(self, lat: float = 0.0, lon: float = 0.0):
        """Generate a synthetic satellite image and transmit it in chunks."""
        import base64

        # Simulate camera settling / exposure time
        time.sleep(1.5)

        img_bytes = self._generate_satellite_image(lat, lon)

        chunk_size   = 512
        total_chunks = (len(img_bytes) + chunk_size - 1) // chunk_size

        logger.info(f"[{self.SAT_ID}] Transmitting image "
                    f"({len(img_bytes):,} bytes, {total_chunks} chunks) "
                    f"for ({lat:.4f}, {lon:.4f})")
        for i in range(total_chunks):
            chunk   = img_bytes[i * chunk_size : (i + 1) * chunk_size]
            encoded = base64.b64encode(chunk).decode('utf-8')
            self._send_msg(MsgType.IMAGE_CHUNK, {
                'chunk_index':  i,
                'total_chunks': total_chunks,
                'data_b64':     encoded,
            })
            time.sleep(0.05)

    def _generate_satellite_image(self, lat: float, lon: float) -> bytes:
        """Render a 400×400 satellite-capture PNG.

        Uses only numpy + optional Pillow — NO matplotlib.
        This is fully thread-safe even when the GUI process is running TkAgg
        on the main thread at the same time.
        """
        import io, math, struct, zlib

        W, H = 400, 400
        cx, cy = W // 2, H // 2

        try:
            import numpy as np

            # ── Deterministic terrain ─────────────────────────────
            seed = int((abs(lat) * 1000 + abs(lon) * 100 + (lat + lon) * 50)) & 0x7FFFFFFF
            rng  = np.random.default_rng(seed)

            # Low-res noise, then upscale via repeat
            sz   = 64
            raw  = rng.random((sz, sz)).astype(np.float32)
            for _ in range(6):                          # box blur
                raw[1:-1, 1:-1] = (raw[:-2, 1:-1] + raw[2:, 1:-1] +
                                   raw[1:-1, :-2] + raw[1:-1, 2:]) / 4
            factor = W // sz
            terrain = np.repeat(np.repeat(raw, factor, axis=0),
                                factor, axis=1)[:H, :W]   # (H, W)

            # Colour palette by latitude
            alat = abs(lat)
            if alat > 60:                              # polar
                lo, hi = (13, 32, 64),   (220, 240, 255)
            elif alat > 35:                            # temperate
                lo, hi = (10, 22, 10),   (120, 160, 60)
            else:                                      # tropical
                lo, hi = (10, 36, 20),   (80,  200, 50)

            t   = terrain[:, :, np.newaxis]            # (H,W,1)
            lo_ = np.array(lo,  dtype=np.float32)
            hi_ = np.array(hi,  dtype=np.float32)
            img = np.clip(lo_ + t * (hi_ - lo_), 0, 255).astype(np.uint8)

            # Darken for realism
            img = (img.astype(np.float32) * 0.72).astype(np.uint8)

            # ── Cloud patches ─────────────────────────────────────
            csz   = 32
            cloud = rng.random((csz, csz)).astype(np.float32)
            cloud[cloud < 0.58] = 0
            cf    = W // csz
            cloud = np.repeat(np.repeat(cloud, cf, axis=0),
                              cf, axis=1)[:H, :W]
            cloud_rgb = (cloud[:, :, np.newaxis] * 180).astype(np.uint8)
            mask      = cloud > 0
            img[mask] = np.clip(
                img[mask].astype(np.int32) + cloud_rgb[mask].astype(np.int32),
                0, 255).astype(np.uint8)

            # ── Scan-line tint (every 8 rows) ─────────────────────
            img[::8, :] = np.clip(img[::8, :].astype(np.int32) + 10,
                                  0, 255).astype(np.uint8)

            GREEN = np.array([0, 220, 136], dtype=np.uint8)
            RED   = np.array([240, 55,  55], dtype=np.uint8)
            DIM_G = np.array([0,  155,  90], dtype=np.uint8)

            # ── Dashed crosshair ──────────────────────────────────
            for x in range(W):
                if abs(x - cx) > 12 and (x // 10) % 2 == 0:
                    img[cy, x] = GREEN
            for y in range(H):
                if abs(y - cy) > 12 and (y // 10) % 2 == 0:
                    img[y, cx] = GREEN

            # ── Centre cross ──────────────────────────────────────
            for i in range(-14, 15):
                if abs(i) > 3:
                    if 0 <= cx + i < W: img[cy, cx + i] = RED
                    if 0 <= cy + i < H: img[cy + i, cx] = RED
            # Centre dot
            for dy in range(-3, 4):
                for dx in range(-3, 4):
                    if dy*dy + dx*dx <= 9:
                        if 0 <= cy+dy < H and 0 <= cx+dx < W:
                            img[cy+dy, cx+dx] = RED

            # ── Reticle circles ───────────────────────────────────
            for deg in range(360):
                rad = math.radians(deg)
                # Inner red circle
                r1 = int(min(W, H) * 0.09)
                rx, ry = int(cx + r1*math.cos(rad)), int(cy + r1*math.sin(rad))
                if 0 <= ry < H and 0 <= rx < W:
                    img[ry, rx] = RED
                # Outer dashed green circle
                r2 = int(min(W, H) * 0.17)
                if deg % 15 < 10:
                    rx, ry = int(cx + r2*math.cos(rad)), int(cy + r2*math.sin(rad))
                    if 0 <= ry < H and 0 <= rx < W:
                        img[ry, rx] = DIM_G

            # ── Corner brackets ───────────────────────────────────
            b = W // 12
            for px, py in [(12, 12), (W-13, 12), (12, H-13), (W-13, H-13)]:
                sx = 1 if px < W//2 else -1
                sy = 1 if py < H//2 else -1
                for i in range(b):
                    nx = px + sx*i
                    if 0 <= py < H and 0 <= nx < W:
                        img[py, nx] = GREEN
                    ny = py + sy*i
                    if 0 <= ny < H and 0 <= px < W:
                        img[ny, px] = GREEN

            # ── Tick marks ────────────────────────────────────────
            tick_len = 8
            for pct in [0.2, 0.3, 0.4, 0.6, 0.7, 0.8]:
                tx = int(W * pct)
                ty = int(H * pct)
                img[cy - tick_len//2 : cy + tick_len//2, tx] = GREEN
                img[ty, cx - tick_len//2 : cx + tick_len//2] = GREEN

            # ── Text via Pillow (optional — falls through if not installed) ────
            try:
                from PIL import Image as PILImage, ImageDraw, ImageFont
                pil = PILImage.fromarray(img, 'RGB')
                draw = ImageDraw.Draw(pil)
                ts   = time.strftime('%Y-%m-%d %H:%M:%S UTC')
                # Try to load a monospace font; fall back to default
                font = font_sm = None
                try:
                    font    = ImageFont.truetype("cour.ttf", 14)
                    font_sm = ImageFont.truetype("cour.ttf", 11)
                except Exception:
                    try:
                        font    = ImageFont.load_default()
                        font_sm = font
                    except Exception:
                        pass
                fg  = (0, 220, 136)
                dim = (80, 110, 140)
                blu = (160, 210, 255)
                kw  = dict(font=font) if font else {}
                kw2 = dict(font=font_sm) if font_sm else {}
                draw.text((10, 8),   'SAT-001  PRECISION CAM', fill=fg,  **kw)
                draw.text((10, 26),  f'LAT  {lat:+.4f}°', fill=blu, **kw)
                draw.text((10, 44),  f'LON  {lon:+.4f}°', fill=blu, **kw)
                draw.text((10, 62),  f'ALT  {self._altitude_km:.0f} km', fill=blu, **kw2)
                draw.text((10, H-20), ts,                        fill=dim, **kw2)
                draw.text((W-90, H-20), f'ORBIT #{self._orbit_number}',
                          fill=dim, **kw2)
                draw.text((W-60, 8), '● LOCK', fill=fg, **kw)
                buf = io.BytesIO()
                pil.save(buf, format='PNG')
                buf.seek(0)
                data = buf.read()
                logger.info(f"[{self.SAT_ID}] Image ready (PIL) {len(data):,} bytes")
                return data
            except ImportError:
                pass   # Pillow not installed — export numpy array without text
            except Exception as e:
                logger.debug(f"[{self.SAT_ID}] PIL text overlay failed: {e}")

            # ── Export numpy array as PNG (no Pillow needed) ──────
            data = self._numpy_to_png(img)
            logger.info(f"[{self.SAT_ID}] Image ready (numpy) {len(data):,} bytes")
            return data

        except Exception as e:
            logger.warning(f"[{self.SAT_ID}] numpy image gen failed: {e} — using stdlib fallback")
            return self._minimal_png_stdlib(lat, lon)

    def _numpy_to_png(self, img_array) -> bytes:
        """Write a numpy (H, W, 3) uint8 array as a PNG using only stdlib."""
        import struct, zlib
        H, W = img_array.shape[:2]

        def chunk(ctype: bytes, data: bytes) -> bytes:
            c = ctype + data
            return struct.pack('>I', len(data)) + c + struct.pack('>I', zlib.crc32(c) & 0xFFFFFFFF)

        rows = bytearray()
        for y in range(H):
            rows.append(0)                     # filter: None
            rows.extend(img_array[y].tobytes())

        return (b'\x89PNG\r\n\x1a\n'
                + chunk(b'IHDR', struct.pack('>IIBBBBB', W, H, 8, 2, 0, 0, 0))
                + chunk(b'IDAT', zlib.compress(bytes(rows), 6))
                + chunk(b'IEND', b''))

    def _minimal_png_stdlib(self, lat: float, lon: float) -> bytes:
        """Pure-stdlib 200×200 PNG — crosshair on dark background."""
        import struct, zlib, math

        W, H  = 200, 200
        cx, cy = W // 2, H // 2

        def chunk(ctype: bytes, data: bytes) -> bytes:
            c = ctype + data
            return struct.pack('>I', len(data)) + c + struct.pack('>I', zlib.crc32(c) & 0xFFFFFFFF)

        sig  = b'\x89PNG\r\n\x1a\n'
        ihdr = chunk(b'IHDR', struct.pack('>IIBBBBB', W, H, 8, 2, 0, 0, 0))

        rows = []
        for y in range(H):
            row = bytearray([0])            # filter byte: None
            for x in range(W):
                dx, dy = x - cx, y - cy
                dist   = math.hypot(dx, dy)
                on_h   = abs(dy) <= 1 and abs(dx) > 4
                on_v   = abs(dx) <= 1 and abs(dy) > 4
                on_ctr = dist < 3.5
                on_cir = abs(dist - 22) < 2
                if on_ctr or on_cir:
                    row += bytes([220, 55, 55])
                elif on_h or on_v:
                    row += bytes([0, 195, 120])
                else:
                    v = max(0, int(12 + 22 * (1 - dist / (W / 2))))
                    row += bytes([0, v, min(255, int(v * 1.7))])
            rows.append(bytes(row))

        idat = chunk(b'IDAT', zlib.compress(b''.join(rows), 6))
        iend = chunk(b'IEND', b'')
        return sig + ihdr + idat + iend

    def _handle_firmware(self, payload: dict):
        from crypto_utils import verify_firmware_hash
        self._set_state(SatelliteState.UPDATING)
        version  = payload.get('version', '?')
        fw_hex   = payload.get('firmware_data', '')
        exp_hash = payload.get('sha256', '')
        success  = False
        if fw_hex:
            fw_bytes = bytes.fromhex(fw_hex)
            if verify_firmware_hash(fw_bytes, exp_hash):
                logger.info(f"[{self.SAT_ID}] Firmware {version} verified – applying")
                time.sleep(0.5)
                success = True
            else:
                logger.error(f"[{self.SAT_ID}] SHA-256 mismatch!")
        self._send_msg(MsgType.FIRMWARE_ACK, {
            'version': version, 'status': 'success' if success else 'hash_error'
        })
        self._set_state(SatelliteState.RECEIVING_COMMANDS)
        self._emit('firmware_updated', {'version': version, 'success': success})

 # ─── Transmitting ────────────────────────────────────────────────────────

    def _send_telemetry(self):
        telem = self._build_telemetry()
        self._send_msg(MsgType.TELEMETRY, telem.to_dict())
        self._set_state(SatelliteState.TRANSMITTING)
        self._emit('telemetry_sent', telem.to_dict())

    def _send_heartbeat(self):
        self._send_msg(MsgType.HEARTBEAT, {'state': int(self._state), 'orbit': self._orbit_number})

    def _flush_stored(self):
        with self._stored_lock:
            msgs = list(self._stored_messages)
            self._stored_messages.clear()
        if msgs:
            logger.info(f"[{self.SAT_ID}] Transmitting {len(msgs)} stored messages")
            for m in msgs:
                if m['type'] == 'telemetry':
                    self._send_msg(MsgType.TELEMETRY, m['data'])

    def _check_distress(self, now: float):
        no_contact = now - self._last_contact_time
        if (no_contact > ProtocolConfig.DISTRESS_TIMEOUT_SEC
                and not self._distress_sent
                and self._in_range
                and self._client.is_connected):
            self._set_state(SatelliteState.REPORTING_PROBLEM)
            self._send_msg(MsgType.DISTRESS, {
                'reason': 'no_contact',
                'duration_sec': no_contact,
                'battery_pct': self._battery_pct,
            })
            self._distress_sent = True
            logger.critical(f"[{self.SAT_ID}] Distress signal! No contact for {no_contact:.0f}s")
            self._emit('distress', {'duration_sec': no_contact})

    # ─── TCP callbacks ────────────────────────────────────────────────────────

    def _on_connected(self):
        logger.info(f"[{self.SAT_ID}] TCP connected to ground station")
        self._last_key_exchange = 0

    def _on_disconnected(self):
        logger.warning(f"[{self.SAT_ID}] TCP disconnected")

    def _set_state(self, new_state: SatelliteState):
        with self._state_lock:
            if self._state != new_state:
                logger.info(f"[{self.SAT_ID}] {self._state.name} → {new_state.name}")
                self._state = new_state
                self._emit('state_changed', {'state': int(new_state)})

    def get_status(self) -> dict:
        return {
            'satellite_id':   self.SAT_ID,
            'state':          int(self._state),
            'state_name':     self._state.name,
            'in_range':       self._in_range,
            'connected':      self._client.is_connected,
            'orbit_number':   self._orbit_number,
            'battery_percent':round(self._battery_pct, 1),
            'temperature':    round(self._temperature, 1),
            'encrypted':      self._encryptor is not None,
            'stored_messages':len(self._stored_messages),
            'error_count':    self._error_count,
            'last_contact_ago':round(time.time() - self._last_contact_time, 1),
        }
