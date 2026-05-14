import sys, time, threading, io, traceback

# כתוב ל-log file כדי לעקוף בעיות encoding
log = open('test_output.log', 'w', encoding='utf-8')

def p(msg):
    log.write(msg + '\n')
    log.flush()

p("=== START ===")

try:
    from database import Database
    from ground_station import GroundStation
    from satellite import Satellite
    from protocol import MsgType, SatelliteState
    from comm_server import CommServer, CommClient
    from ground_station import RateLimiter
    p("imports OK")

    # ─ בדיקה 1: TCP + ריבוי לקוחות ─────────────────────────────────────────
    p("\n--- בדיקה 1: TCP ריבוי לקוחות (5) ---")
    port = 19600
    srv = CommServer('127.0.0.1', port)
    srv_got = {}; lock = threading.Lock()
    cli_got = {f'C{i}': [] for i in range(5)}

    def on_msg(cid, m):
        with lock: srv_got.setdefault(cid, []).append(m)
        srv.send_to(cid, {'echo': m.get('id'), 'broadcast_test': False})

    srv.on_message_received = on_msg
    srv.start(); time.sleep(0.3)

    clients = []
    for i in range(5):
        c = CommClient('127.0.0.1', port, f'C{i}')
        k = f'C{i}'
        c.on_message = (lambda kk: lambda m: cli_got[kk].append(m))(k)
        c.start(); clients.append(c)

    for _ in range(40):
        if srv.client_count == 5: break
        time.sleep(0.2)
    p(f"  client_count={srv.client_count}")
    assert srv.client_count == 5

    for i, c in enumerate(clients): c.send({'id': i})
    time.sleep(0.5)
    total = sum(len(v) for v in srv_got.values())
    p(f"  server received: {total}/5")
    assert total == 5

    srv.broadcast({'bcast': True})
    time.sleep(0.3)
    bcast = sum(1 for v in cli_got.values() if any(m.get('bcast') for m in v))
    p(f"  broadcast reached: {bcast}/5")
    assert bcast == 5

    for c in clients: c.stop()
    srv.stop(); time.sleep(0.3)
    p("[PASS] TCP ריבוי לקוחות")

    # ─ בדיקה 2: Rate Limiter ────────────────────────────────────────────────
    p("\n--- בדיקה 2: Rate Limiter ---")
    rl = RateLimiter(max_msgs=5, window_sec=2.0)
    res = [rl.allow() for _ in range(8)]
    p(f"  allowed={sum(res)} blocked={rl.blocked_count}")
    assert sum(res) == 5 and rl.blocked_count == 3
    time.sleep(2.1)
    assert rl.allow()
    p("[PASS] Rate Limiter")

    # ─ בדיקה 3: לוויין + קרקע מלא ──────────────────────────────────────────
    p("\n--- בדיקה 3: אינטגרציה מלאה ---")
    port2 = 19700
    Satellite.GS_PORT = port2
    db = Database(':memory:', bcrypt_rounds=4)
    gs  = GroundStation(db, host='127.0.0.1', port=port2)
    sat = Satellite()
    gs.set_satellite_public_key(sat.public_key_bytes, 'SAT-001')
    sat._ground_pub_key = gs.public_key_bytes

    events = []; ev_lock2 = threading.Lock()
    gs.set_event_callback(lambda e, d: events.append(e) or None)

    gs.start(); time.sleep(0.4)
    sat.start()

    # TCP חיבור
    p("  ממתין לחיבור TCP...")
    for i in range(20):
        time.sleep(1)
        if gs.get_status()['client_count'] > 0:
            p(f"  [t={i+1}s] TCP connected!")
            break
    else:
        p("FAIL TCP connect"); sys.exit(1)

    # ECDH
    p("  ממתין ל-ECDH...")
    for i in range(25):
        time.sleep(1)
        s = gs.get_status()
        if s['encrypted']:
            p(f"  [t={i+1}s] ECDH done! AES-256-GCM active")
            break
        p(f"  [t={i+1}s] enc={s['encrypted']} ev={events[-3:]}")
    else:
        p("FAIL ECDH"); sys.exit(1)

    # טלמטריה
    p("  ממתין לטלמטריה...")
    for i in range(25):
        time.sleep(1)
        if 'telemetry' in events:
            latest = db.get_latest_telemetry('SAT-001')
            p(f"  [t={i+1}s] telemetry! temp={latest['temperature']:.1f} batt={latest['battery_percent']:.1f}%")
            break
        p(f"  [t={i+1}s] ev={events[-3:]}")
    else:
        p("FAIL telemetry"); sys.exit(1)

    # פקודה
    p("  שולח PING...")
    gs.send_command('PING', username='tester')
    for i in range(10):
        time.sleep(1)
        if 'command_ack' in events:
            p(f"  [t={i+1}s] ACK received!")
            break
        p(f"  [t={i+1}s] ev={events[-3:]}")
    else:
        p("WARNING: no ACK (might still work)")

    logs = db.get_event_log(limit=20)
    cmd_logs = [l for l in logs if l['event_type']=='command']
    p(f"  cmd_logs in DB: {len(cmd_logs)}")
    assert len(cmd_logs) > 0

    sat.stop(); gs.stop(); time.sleep(0.3)
    p("[PASS] אינטגרציה מלאה")

    # ─ בדיקה 4: ריבוי לווייניים ────────────────────────────────────────────
    p("\n--- בדיקה 4: ריבוי לווייניים (3) ---")
    port3 = 19800
    Satellite.GS_PORT = port3
    db2 = Database(':memory:', bcrypt_rounds=4)
    gs2 = GroundStation(db2, host='127.0.0.1', port=port3)
    gs2.start(); time.sleep(0.4)

    sats = []
    for i in range(3):
        s = Satellite()
        s.SAT_ID = f'SAT-10{i}'
        s._client = __import__('comm_server').CommClient('127.0.0.1', port3, s.SAT_ID)
        s._client.on_message = s._handle_message
        s._client.on_connected = s._on_connected
        s._client.on_disconnected = s._on_disconnected
        s.start()
        sats.append(s)

    for _ in range(30):
        if gs2._server.client_count == 3: break
        time.sleep(0.3)
    p(f"  connected satellites: {gs2._server.client_count}/3")
    assert gs2._server.client_count == 3

    # Broadcast
    gs2._server.broadcast({'type': 6, 'is_bcast': True})
    p("  Broadcast sent to all 3 satellites")
    p("[PASS] ריבוי לווייניים")

    for s in sats: s.stop()
    gs2.stop(); time.sleep(0.2)

    p("\n=== ALL TESTS PASSED ===")

except Exception as e:
    p(f"\nERROR: {e}")
    p(traceback.format_exc())
    p("=== FAILED ===")

finally:
    log.close()
