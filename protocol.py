"""
protocol.py - .

 :
  [1B type][2B seq][8B timestamp][2B payload_len][NB payload][64B signature][4B checksum]

: AES-256-GCM -payload ECDH.
: Ed25519 hash -payload .
"""

import json
import struct
import hashlib
import time
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any, Optional


# ─── ───────────────────────────────────────────────────────────────

class MsgType(IntEnum):
 TELEMETRY = 0x01 #
 COMMAND = 0x02 #
 COMMAND_ACK = 0x03 #
 KEY_EXCHANGE_INIT = 0x04 # (ECDH public key)
 KEY_EXCHANGE_RESP = 0x05 #
 HEARTBEAT = 0x06 # - 
 DISTRESS = 0x07 #
 FIRMWARE_UPDATE = 0x08 # OTA
 FIRMWARE_ACK = 0x09 #
 ERROR_REPORT = 0x0A #
 IMAGE_CHUNK = 0x0B #


# ─── ───────────────────────────────────────────────────────────────

class SatelliteState(IntEnum):
 SLEEPING = 0 # - 
 RECEIVING_COMMANDS = 1 #
 UPDATING = 2 # /
 REPORTING_PROBLEM = 3 #
 TRANSMITTING = 4 #
 OUT_OF_RANGE = 5 # - 


# ─── Command Types ───────────────────────────────────────────────────────────────

class CommandType(IntEnum):
    PING               = 0x01
    SET_SLEEP_MODE     = 0x02
    WAKE_UP            = 0x03
    REQUEST_TELEMETRY  = 0x04
    REBOOT             = 0x05
    UPDATE_FIRMWARE    = 0x06
    SET_TRANSMIT_INTERVAL = 0x07
    EMERGENCY_SHUTDOWN = 0x08
    PRECISION_POINTING = 0x09  # point camera and capture image


# ─── Telemetry Data Structure ────────────────────────────────────────────────

@dataclass
class TelemetryData:
    """Telemetry data reported by the satellite."""
    timestamp: float
    temperature_celsius: float      # temperature (°C)
    battery_voltage: float          # battery voltage (V)
    battery_percent: float          # battery percentage
    solar_current_ma: float         # solar panel current (mA)
    altitude_km: float              # altitude (km)
    velocity_kmps: float            # velocity (km/s)
    signal_strength_dbm: float      # signal strength (dBm)
    cpu_temp_celsius: float         # CPU temperature
    memory_usage_percent: float     # memory usage
    error_count: int                # error counter since boot
    orbit_number: int               # orbit cycle number
    state: SatelliteState = SatelliteState.SLEEPING

    def to_dict(self) -> dict:
        return {
            'timestamp': self.timestamp,
            'temperature': self.temperature_celsius,
            'battery_voltage': self.battery_voltage,
            'battery_percent': self.battery_percent,
            'solar_current_ma': self.solar_current_ma,
            'altitude_km': self.altitude_km,
            'velocity_kmps': self.velocity_kmps,
            'signal_strength_dbm': self.signal_strength_dbm,
            'cpu_temp': self.cpu_temp_celsius,
            'memory_percent': self.memory_usage_percent,
            'error_count': self.error_count,
            'orbit_number': self.orbit_number,
            'state': int(self.state),
        }

    @classmethod
    def from_dict(cls, d: dict) -> 'TelemetryData':
        return cls(
            timestamp=d['timestamp'],
            temperature_celsius=d['temperature'],
            battery_voltage=d['battery_voltage'],
            battery_percent=d['battery_percent'],
            solar_current_ma=d['solar_current_ma'],
            altitude_km=d['altitude_km'],
            velocity_kmps=d['velocity_kmps'],
            signal_strength_dbm=d['signal_strength_dbm'],
            cpu_temp_celsius=d['cpu_temp'],
            memory_usage_percent=d['memory_percent'],
            error_count=d['error_count'],
            orbit_number=d['orbit_number'],
            state=SatelliteState(d['state']),
        )


# ─── ─────────────────────────────────────────────────────────

PACKET_MAGIC = b'\xAB\xCD'   # packet start marker
PACKET_VERSION = 0x01


@dataclass
class Packet:
    """Communication packet between satellite and ground station."""
    msg_type:    MsgType
    sender_id:   str
    receiver_id: str
    seq_num:     int
    timestamp:   float
    payload:     dict
    # filled after encryption/signing:
    nonce:       bytes = field(default_factory=bytes)
    encrypted_payload: bytes = field(default_factory=bytes)
    signature:   bytes = field(default_factory=bytes)

    # ─── Serialisation (payload already encrypted) ────────────────────────────

    def pack_for_wire(self) -> bytes:
        """Pack for wire transmission (payload already encrypted)."""
        sender_b   = self.sender_id.encode()[:32]
        receiver_b = self.receiver_id.encode()[:32]
        payload_b  = self.encrypted_payload or json.dumps(self.payload).encode()
        nonce_b    = self.nonce if self.nonce else b'\x00' * 12
        sig_b      = self.signature if self.signature else b'\x00' * 64

        header = struct.pack(
            '>2sBBHQH32s32s12s',
            PACKET_MAGIC,
            PACKET_VERSION,
            int(self.msg_type),
            self.seq_num % 0xFFFF,
            int(self.timestamp * 1000) & 0xFFFFFFFFFFFFFFFF,
            len(payload_b),
            sender_b.ljust(32, b'\x00'),
            receiver_b.ljust(32, b'\x00'),
            nonce_b,
        )
        raw = header + payload_b + sig_b
        checksum = hashlib.sha256(raw).digest()[:4]
        return raw + checksum

    @classmethod
    def unpack_from_wire(cls, data: bytes) -> Optional['Packet']:
        """Unpack from wire with checksum verification."""
        try:
            if len(data) < 77:
                return None
 # checksum
            raw, cs = data[:-4], data[-4:]
            if hashlib.sha256(raw).digest()[:4] != cs:
                return None
 # magic
            if raw[:2] != PACKET_MAGIC:
                return None

            header_size = 2 + 1 + 1 + 2 + 8 + 2 + 32 + 32 + 12  # = 92
            magic, ver, mtype, seq, ts_ms, plen, sender_b, receiver_b, nonce = \
                struct.unpack('>2sBBHQH32s32s12s', raw[:header_size])

            payload_b  = raw[header_size : header_size + plen]
            signature  = raw[header_size + plen : header_size + plen + 64]

            sender   = sender_b.rstrip(b'\x00').decode()
            receiver = receiver_b.rstrip(b'\x00').decode()

            pkt = cls(
                msg_type=MsgType(mtype),
                sender_id=sender,
                receiver_id=receiver,
                seq_num=seq,
                timestamp=ts_ms / 1000.0,
                payload={},
                nonce=nonce,
                encrypted_payload=payload_b,
                signature=signature,
            )
            return pkt
        except Exception:
            return None

    def compute_sign_data(self) -> bytes:
        """Data to sign: header (without signature) + encrypted payload."""
        return (
            self.sender_id.encode() +
            self.receiver_id.encode() +
            struct.pack('>HQ', self.seq_num, int(self.timestamp * 1000)) +
            bytes([int(self.msg_type)]) +
            (self.encrypted_payload or b'')
        )


# ─── Protocol Constants ───────────────────────────────────────────────────────

class ProtocolConfig:
    KEY_EXCHANGE_INTERVAL_SEC  = 120    # key exchange every 2 minutes
    TELEMETRY_INTERVAL_SEC     = 5      # telemetry every 5 seconds (faster graph updates)
    HEARTBEAT_INTERVAL_SEC     = 15     # heartbeat every 15 seconds
    DISTRESS_TIMEOUT_SEC       = 3600   # distress signal if no contact for 1 hour
    ORBIT_PERIOD_SEC           = 300    # orbit period 5 min (realistic demo)
    CONTACT_WINDOW_SEC         = 265    # in-range 265 s, out-of-range ~35 s per orbit
    MAX_QUEUE_SIZE             = 200    # max satellite message queue
    RATE_LIMIT_MAX_MSGS        = 50     # max messages per rate-limit window
    RATE_LIMIT_WINDOW_SEC      = 10     # rate-limiting window
    BIT_FLIP_PROBABILITY       = 0.002  # cosmic radiation bit-flip probability
    MAX_FIRMWARE_SIZE_BYTES    = 1 * 1024 * 1024  # 1 MB max firmware size
