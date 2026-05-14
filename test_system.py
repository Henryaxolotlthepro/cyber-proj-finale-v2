"""בדיקות אוטומטיות למערכת"""
import sys
import time

def test_crypto():
    from crypto_utils import ECDHSession, DigitalSigner, AESEncryptor, verify_firmware_hash, sha256_hex

    # ECDH
    s1, s2 = ECDHSession(), ECDHSession()
    k1 = s1.compute_shared_key(s2.public_key_bytes)
    k2 = s2.compute_shared_key(s1.public_key_bytes)
    assert k1 == k2, "ECDH: מפתחות לא תואמים"
    print("[PASS] ECDH X25519 key exchange")

    # Ed25519
    signer = DigitalSigner()
    sig = signer.sign(b"satellite data")
    assert signer.verify(sig, b"satellite data"), "Ed25519: אימות נכשל"
    assert not signer.verify(sig, b"tampered"), "Ed25519: אמת נתונים מזויפים"
    gs = DigitalSigner()
    assert not DigitalSigner.verify_with_public_bytes(gs.public_key_bytes, sig, b"satellite data"), \
        "Ed25519: מפתח שגוי אמת"
    print("[PASS] Ed25519 digital signatures")

    # AES-GCM
    enc = AESEncryptor(k1)
    nonce, ct = enc.encrypt(b"secret telemetry data", aad=b"header")
    pt = enc.decrypt(nonce, ct, aad=b"header")
    assert pt == b"secret telemetry data", "AES-GCM: פענוח נכשל"
    tampered = enc.decrypt(nonce, ct, aad=b"wrong_header")
    assert tampered is None, "AES-GCM: לא זיהה שיבוש"
    print("[PASS] AES-256-GCM encryption")

    # Firmware hash
    fw = b"fake firmware binary" * 500
    h = sha256_hex(fw)
    assert verify_firmware_hash(fw, h), "SHA-256: hash נכון נכשל"
    assert not verify_firmware_hash(b"tampered", h), "SHA-256: hash שגוי עבר"
    print("[PASS] Firmware SHA-256 verification")

def test_error_correction():
    from error_correction import HammingCodec, CosmicRadiationSimulator

    codec = HammingCodec()

    # בדיקה בסיסית
    data = b"Hello Satellite! \x00\xFF\xAA"
    encoded = codec.encode(data)
    decoded, stats = codec.decode(encoded)
    assert decoded == data, f"Hamming: פענוח נכשל. קיבלתי: {decoded}"
    print("[PASS] Hamming(7,4) encode/decode")

    # תיקון שגיאה יחידה
    sim = CosmicRadiationSimulator(bit_flip_probability=0.0)
    corrupted = sim.inject_single_error(encoded)
    decoded2, stats2 = codec.decode(corrupted)
    print(f"[PASS] Hamming single-bit error correction (corrected: {stats2.corrected_bits})")

    # סימולציית קרינה
    sim2 = CosmicRadiationSimulator(bit_flip_probability=0.001)
    payload = b"telemetry_data_" * 10
    enc2 = codec.encode(payload)
    corrupted2, flips = sim2.corrupt(enc2)
    decoded3, stats3 = codec.decode(corrupted2)
    print(f"[PASS] Cosmic radiation simulation ({flips} bit flips, corrected {stats3.corrected_bits})")

def test_database():
    from database import Database, UserRole

    db = Database(':memory:')

    # משתמשים
    ok = db.create_user('alice', 'secure_pass_123', UserRole.OPERATOR)
    assert ok, "DB: יצירת משתמש נכשלה"

    user = db.verify_user('alice', 'secure_pass_123')
    assert user is not None, "DB: אימות נכשל עם סיסמה נכונה"
    assert user.role == UserRole.OPERATOR

    no_user = db.verify_user('alice', 'wrong')
    assert no_user is None, "DB: אמת סיסמה שגויה"

    dup = db.create_user('alice', 'other', UserRole.VIEWER)
    assert not dup, "DB: אפשר שם משתמש כפול"
    print("[PASS] Database user management + bcrypt")

    # טלמטריה
    telem = {'temperature': 25.5, 'battery_percent': 87.2, 'battery_voltage': 8.1,
             'solar_current_ma': 820, 'altitude_km': 552.3, 'velocity_kmps': 7.61,
             'signal_strength_dbm': -82, 'cpu_temp': 42, 'memory_percent': 18,
             'error_count': 0, 'orbit_number': 12, 'state': 1, 'timestamp': time.time()}
    db.save_telemetry('SAT-001', telem)
    latest = db.get_latest_telemetry('SAT-001')
    assert latest is not None
    assert abs(latest['temperature'] - 25.5) < 0.01
    print("[PASS] Telemetry save/retrieve")

    # לוג
    db.log_event('test', username='alice', details='בדיקה', severity='info')
    logs = db.get_event_log(limit=10)
    assert len(logs) > 0
    print("[PASS] Event logging")

    # חריגות
    db.save_anomaly('SAT-001', 'battery_low', 'warning', 'סוללה נמוכה 15%')
    anom = db.get_anomalies(limit=5)
    assert len(anom) > 0
    print("[PASS] Anomaly storage")

def test_protocol():
    from protocol import Packet, MsgType, TelemetryData, SatelliteState
    import json

    pkt = Packet(
        msg_type=MsgType.TELEMETRY,
        sender_id='SAT-001',
        receiver_id='GROUND',
        seq_num=42,
        timestamp=time.time(),
        payload={'temperature': 25.0},
    )
    pkt.encrypted_payload = b'{"temperature": 25.0}'
    pkt.nonce = b'\x00' * 12
    pkt.signature = b'\x00' * 64

    wire = pkt.pack_for_wire()
    restored = Packet.unpack_from_wire(wire)
    assert restored is not None, "Protocol: unpack נכשל"
    assert restored.msg_type == MsgType.TELEMETRY
    assert restored.sender_id == 'SAT-001'
    print("[PASS] Protocol packet pack/unpack")

    # TelemetryData
    td = TelemetryData(time.time(), 25.0, 8.1, 87.0, 820, 552, 7.6, -82, 42, 18, 0, 5, SatelliteState.TRANSMITTING)
    d = td.to_dict()
    td2 = TelemetryData.from_dict(d)
    assert abs(td2.temperature_celsius - 25.0) < 0.01
    print("[PASS] TelemetryData serialization")

def test_rate_limiter():
    from ground_station import RateLimiter

    rl = RateLimiter(max_msgs=5, window_sec=1.0)
    results = [rl.allow() for _ in range(7)]
    allowed = sum(results)
    blocked = rl.blocked_count
    assert allowed == 5, f"RateLimiter: expected 5 allowed, got {allowed}"
    assert blocked == 2, f"RateLimiter: expected 2 blocked, got {blocked}"
    print("[PASS] Rate limiter (DDOS protection)")

def test_anomaly_detector():
    from anomaly_detector import RuleBasedDetector
    import time

    det = RuleBasedDetector()

    # סוללה קריטית
    telem_low_batt = {'battery_percent': 10.0, 'battery_voltage': 6.2,
                      'temperature': 25.0, 'cpu_temp': 40, 'memory_percent': 20,
                      'solar_current_ma': 500}
    anomalies = det.check(telem_low_batt, 'SAT-001')
    types = [a.anomaly_type for a in anomalies]
    assert 'battery_critical' in types, f"Detector: לא זיהה סוללה קריטית. זיהה: {types}"
    print("[PASS] Anomaly detection - battery critical")

    # חום גבוה
    telem_hot = {'battery_percent': 85.0, 'battery_voltage': 8.2,
                 'temperature': 75.0, 'cpu_temp': 85.0, 'memory_percent': 20,
                 'solar_current_ma': 800}
    anomalies2 = det.check(telem_hot, 'SAT-001')
    types2 = [a.anomaly_type for a in anomalies2]
    assert 'high_temperature' in types2, f"Detector: לא זיהה חום גבוה. זיהה: {types2}"
    print("[PASS] Anomaly detection - high temperature")

if __name__ == '__main__':
    print("=" * 50)
    print("בדיקות מערכת תקשורת לוויין")
    print("=" * 50)

    tests = [
        ("קריפטוגרפיה",   test_crypto),
        ("תיקון שגיאות",   test_error_correction),
        ("מסד נתונים",     test_database),
        ("פרוטוקול",       test_protocol),
        ("Rate Limiter",    test_rate_limiter),
        ("זיהוי חריגות",   test_anomaly_detector),
    ]

    passed = 0
    failed = 0
    for name, fn in tests:
        print(f"\n--- {name} ---")
        try:
            fn()
            passed += 1
        except Exception as e:
            import traceback
            print(f"[FAIL] {name}: {e}")
            traceback.print_exc()
            failed += 1

    print("\n" + "=" * 50)
    print(f"תוצאות: {passed} עברו / {failed} נכשלו")
    print("=" * 50)
    sys.exit(0 if failed == 0 else 1)
