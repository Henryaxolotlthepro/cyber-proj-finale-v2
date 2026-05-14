"""
בדיקת אינטגרציה - TCP, ריבוי לקוחות, ECDH, הצפנה, פקודות.
"""
import sys
import time
import threading
sys.stdout.reconfigure(encoding='utf-8')

from comm_server import CommServer, CommClient
from database import Database
from ground_station import GroundStation, RateLimiter
from satellite import Satellite
from protocol import MsgType, SatelliteState, ProtocolConfig

PASS = "[PASS]"
FAIL = "[FAIL]"

# ─── כלי עזר ─────────────────────────────────────────────────────────────────

def wait_for(condition_fn, timeout=15, interval=0.5, label=''):
    """המתן עד שתנאי מתקיים. מחזיר True אם הצליח."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        if condition_fn():
            return True
        time.sleep(interval)
    return False

PORT_BASE = 19200  # פורט התחלתי לבדיקות
_port = PORT_BASE

def next_port():
    global _port
    _port += 1
    return _port


# ════════════════════════════════════════════════════════════════════════════════
# בדיקה 1: TCP בסיסי - שרת ולקוח
# ════════════════════════════════════════════════════════════════════════════════
def test_basic_tcp():
    print("\n--- בדיקה 1: TCP שרת/לקוח בסיסי ---")
    port = next_port()
    server = CommServer('127.0.0.1', port)

    srv_received = []
    cli_received = []

    server.on_message_received = lambda cid, msg: (
        srv_received.append(msg),
        server.send_to(cid, {'reply': 'pong', 'num': msg.get('num', 0) + 1})
    )
    server.start()
    time.sleep(0.2)

    client = CommClient('127.0.0.1', port, 'TEST-CLIENT')
    client.on_message = lambda m: cli_received.append(m)
    client.start()

    # המתן לחיבור
    assert wait_for(lambda: server.client_count > 0, timeout=5, label='client connect'), \
        "לקוח לא התחבר"
    print(f"{PASS} לקוח התחבר לשרת")

    # שלח הודעה
    client.send({'msg': 'ping', 'num': 10})

    assert wait_for(lambda: len(srv_received) > 0, timeout=5), "שרת לא קיבל"
    assert srv_received[0]['num'] == 10
    print(f"{PASS} שרת קיבל הודעה מהלקוח (num={srv_received[0]['num']})")

    assert wait_for(lambda: len(cli_received) > 0, timeout=5), "לקוח לא קיבל תשובה"
    assert cli_received[0]['reply'] == 'pong'
    assert cli_received[0]['num'] == 11
    print(f"{PASS} לקוח קיבל תשובה מהשרת (num={cli_received[0]['num']})")

    client.stop()
    server.stop()
    time.sleep(0.3)


# ════════════════════════════════════════════════════════════════════════════════
# בדיקה 2: ריבוי לקוחות במקביל
# ════════════════════════════════════════════════════════════════════════════════
def test_multiple_clients():
    print("\n--- בדיקה 2: ריבוי לקוחות (5 לקוחות במקביל) ---")
    port = next_port()
    N = 5
    server = CommServer('127.0.0.1', port)

    srv_msgs   = {}
    srv_lock   = threading.Lock()
    cli_msgs   = {f'C{i}': [] for i in range(N)}

    def on_srv_msg(cid, msg):
        with srv_lock:
            srv_msgs.setdefault(cid, []).append(msg)
        server.send_to(cid, {'echo': msg.get('id'), 'from_server': True})

    server.on_message_received = on_srv_msg
    server.start()
    time.sleep(0.2)

    clients = []
    for i in range(N):
        c = CommClient('127.0.0.1', port, f'C{i}')
        idx = i
        c.on_message = lambda m, k=f'C{idx}': cli_msgs[k].append(m)
        c.start()
        clients.append(c)

    # המתן לחיבור כולם
    assert wait_for(lambda: server.client_count == N, timeout=8), \
        f"רק {server.client_count}/{N} לקוחות התחברו"
    print(f"{PASS} {N} לקוחות התחברו בו-זמנית")

    # כל לקוח שולח הודעה
    for i, c in enumerate(clients):
        c.send({'id': i, 'data': f'from client {i}'})

    assert wait_for(lambda: sum(len(v) for v in srv_msgs.values()) == N, timeout=5), \
        f"שרת קיבל רק {sum(len(v) for v in srv_msgs.values())}/{N}"
    print(f"{PASS} שרת קיבל הודעה מכל {N} לקוחות")

    # בדוק echo
    assert wait_for(lambda: all(len(v) >= 1 for v in cli_msgs.values()), timeout=5), \
        "לא כל הלקוחות קיבלו echo"
    print(f"{PASS} כל {N} לקוחות קיבלו תשובה מהשרת")

    # Broadcast
    broadcast_count = [0]
    for c in clients:
        old_cb = c.on_message
        c.on_message = lambda m, cb=old_cb: (
            broadcast_count.__setitem__(0, broadcast_count[0] + 1),
            cb(m)
        ) if m.get('is_broadcast') else cb(m)

    server.broadcast({'is_broadcast': True, 'hello': 'everyone'})
    assert wait_for(lambda: broadcast_count[0] == N, timeout=5), \
        f"Broadcast הגיע ל-{broadcast_count[0]}/{N}"
    print(f"{PASS} Broadcast הגיע לכל {N} לקוחות")

    for c in clients:
        c.stop()
    server.stop()
    time.sleep(0.3)


# ════════════════════════════════════════════════════════════════════════════════
# בדיקה 3: Rate Limiter
# ════════════════════════════════════════════════════════════════════════════════
def test_rate_limiter():
    print("\n--- בדיקה 3: Rate Limiter (DDOS protection) ---")
    rl = RateLimiter(max_msgs=5, window_sec=2.0)

    results = [rl.allow() for _ in range(8)]
    assert sum(results) == 5,   f"expected 5 allowed, got {sum(results)}"
    assert rl.blocked_count == 3, f"expected 3 blocked, got {rl.blocked_count}"
    print(f"{PASS} 5 הודעות עברו, 3 חסומות (window=2s)")

    # אחרי פקיעת החלון - מתאפס
    time.sleep(2.2)
    assert rl.allow(), "לא מתאפס אחרי החלון"
    print(f"{PASS} Rate limiter מתאפס אחרי חלון הזמן")


# ════════════════════════════════════════════════════════════════════════════════
# בדיקה 4: אינטגרציה מלאה - לוויין + קרקע + ECDH + טלמטריה + פקודה
# ════════════════════════════════════════════════════════════════════════════════
def test_full_integration():
    print("\n--- בדיקה 4: אינטגרציה מלאה ---")
    port = next_port()
    db   = Database(':memory:', bcrypt_rounds=4)

    # OverRide הפורט בלוויין
    Satellite.GS_PORT = port

    gs  = GroundStation(db, host='127.0.0.1', port=port)
    sat = Satellite(ground_public_key=None)

    gs.set_satellite_public_key(sat.public_key_bytes)
    sat._ground_pub_key = gs.public_key_bytes

    events    = []
    ev_lock   = threading.Lock()
    def on_ev(e, d):
        with ev_lock:
            events.append(e)

    gs.set_event_callback(on_ev)

    gs.start()
    time.sleep(0.3)
    sat.start()

    # ── 4a: חיבור TCP ──────────────────────────────────────────────────────────
    assert wait_for(lambda: gs.get_status()['client_count'] > 0, timeout=15), \
        "לוויין לא התחבר תוך 15ש"
    print(f"{PASS} לוויין התחבר לשרת TCP (port={port})")

    # ── 4b: ECDH key exchange ──────────────────────────────────────────────────
    assert wait_for(lambda: gs.get_status()['encrypted'], timeout=20), \
        "ECDH לא הושלם תוך 20ש"
    print(f"{PASS} ECDH הושלם - מפתח AES-256 מוחלף")

    # ── 4c: קבלת טלמטריה ──────────────────────────────────────────────────────
    assert wait_for(lambda: 'telemetry' in events, timeout=25), \
        "טלמטריה לא הגיעה תוך 25ש"
    latest = db.get_latest_telemetry('SAT-001')
    assert latest is not None
    print(f"{PASS} טלמטריה נשמרה ב-DB  "
          f"[temp={latest['temperature']:.1f}°C  batt={latest['battery_percent']:.1f}%]")

    # ── 4d: שליחת פקודה + ACK ─────────────────────────────────────────────────
    gs.send_command('PING', username='tester')
    assert wait_for(lambda: 'command_ack' in events, timeout=10), \
        "לא קיבלנו ACK לפקודת PING"
    print(f"{PASS} פקודת PING נשלחה, ACK התקבל")

    # ── 4e: לוג DB ────────────────────────────────────────────────────────────
    logs = db.get_event_log(limit=50)
    cmd_logs = [l for l in logs if l['event_type'] == 'command']
    assert len(cmd_logs) > 0
    assert cmd_logs[0]['username'] == 'tester'
    print(f"{PASS} פקודה נרשמה בלוג DB עם שם משתמש 'tester'")

    sat.stop()
    gs.stop()
    time.sleep(0.5)


# ════════════════════════════════════════════════════════════════════════════════
# בדיקה 5: store-and-forward
# ════════════════════════════════════════════════════════════════════════════════
def test_store_and_forward():
    print("\n--- בדיקה 5: Store-and-Forward ---")
    port = next_port()
    db   = Database(':memory:', bcrypt_rounds=4)
    Satellite.GS_PORT = port

    gs  = GroundStation(db, host='127.0.0.1', port=port)
    sat = Satellite()
    gs.set_satellite_public_key(sat.public_key_bytes)
    sat._ground_pub_key = gs.public_key_bytes

    gs.start()
    time.sleep(0.3)
    sat.start()

    # המתן לחיבור ראשוני
    wait_for(lambda: gs.get_status()['encrypted'], timeout=20)

    # הוצא לוויין מטווח - ישירות
    sat._in_range = False
    sat._set_state(SatelliteState.SLEEPING)
    print("  לוויין מחוץ לטווח - אגירת הודעות")
    time.sleep(ProtocolConfig.TELEMETRY_INTERVAL_SEC + 3)

    stored = len(sat._stored_messages)
    assert stored > 0, "לא נאגרו הודעות"
    print(f"{PASS} {stored} הודעות נאגרו בזמן OUT_OF_RANGE")

    # החזר לטווח
    sat._orbit_start = time.time()
    sat._in_range    = True
    sat._set_state(SatelliteState.RECEIVING_COMMANDS)
    print("  לוויין חזר לטווח - שידור הודעות שנאגרו")
    time.sleep(5)

    telem_count = len(db.get_telemetry('SAT-001'))
    assert telem_count > 0, "לא נשמרה טלמטריה אחרי שידור"
    print(f"{PASS} {telem_count} רשומות טלמטריה נשמרו ב-DB לאחר שידור")

    sat.stop()
    gs.stop()
    time.sleep(0.3)


# ════════════════════════════════════════════════════════════════════════════════
# בדיקה 6: ריבוי לווייניים (multi-satellite)
# ════════════════════════════════════════════════════════════════════════════════
def test_multi_satellite():
    print("\n--- בדיקה 6: ריבוי לווייניים (multi-client) ---")
    port = next_port()
    db   = Database(':memory:', bcrypt_rounds=4)
    Satellite.GS_PORT = port

    gs = GroundStation(db, host='127.0.0.1', port=port)
    gs.start()
    time.sleep(0.3)

    # 3 לווייניים
    sats = []
    for i in range(3):
        s = Satellite()
        gs.set_satellite_public_key(s.public_key_bytes)  # הוסף כל public key
        s._ground_pub_key = gs.public_key_bytes
        s.SAT_ID = f'SAT-00{i+1}'   # ID ייחודי לכל לוויין
        s.start()
        sats.append(s)

    # המתן שכולם יתחברו
    assert wait_for(lambda: gs._server.client_count == 3, timeout=15), \
        f"רק {gs._server.client_count}/3 לווייניים התחברו"
    print(f"{PASS} 3 לווייניים מחוברים לשרת בו-זמנית")

    # Broadcast מהשרת לכל הלווייניים
    recv_count = [0]
    lock = threading.Lock()
    for s in sats:
        old_msg = s._client.on_message
        def make_cb(old):
            def cb(m):
                if m.get('is_broadcast'):
                    with lock:
                        recv_count[0] += 1
                old(m)
            return cb
        s._client.on_message = make_cb(old_msg)

    gs._server.broadcast({'type': int(MsgType.HEARTBEAT), 'is_broadcast': True})
    assert wait_for(lambda: recv_count[0] == 3, timeout=5), \
        f"Broadcast הגיע ל-{recv_count[0]}/3"
    print(f"{PASS} Broadcast הגיע לכל 3 הלווייניים")

    for s in sats:
        s.stop()
    gs.stop()
    time.sleep(0.3)


# ════════════════════════════════════════════════════════════════════════════════
# בדיקה 7: אימות חתימה - דחיית הודעה מזויפת
# ════════════════════════════════════════════════════════════════════════════════
def test_signature_verification():
    print("\n--- בדיקה 7: אימות חתימה דיגיטלית ---")
    port = next_port()
    db   = Database(':memory:', bcrypt_rounds=4)
    Satellite.GS_PORT = port

    gs  = GroundStation(db, host='127.0.0.1', port=port)
    sat = Satellite()
    gs.set_satellite_public_key(sat.public_key_bytes)
    sat._ground_pub_key = gs.public_key_bytes

    invalid_sig_events = []
    original_cb = None
    def on_ev(e, d):
        if e == 'invalid_signature':
            invalid_sig_events.append(d)
    gs.set_event_callback(on_ev)

    gs.start()
    time.sleep(0.3)
    sat.start()

    # המתן לחיבור
    wait_for(lambda: gs._server.client_count > 0, timeout=10)

    # שלח הודעה עם חתימה מזויפת ישירות לשרת
    from comm_server import CommClient as RawClient
    attacker = RawClient('127.0.0.1', port, 'ATTACKER')
    attacker.start()
    wait_for(lambda: gs._server.client_count > 1, timeout=5)

    # הודעה עם חתימה שגויה
    fake_msg = {
        'type':      int(MsgType.COMMAND),
        'sender':    'SAT-001',
        'receiver':  'GROUND',
        'seq':       999,
        'ts':        time.time(),
        'nonce':     '',
        'data':      b'{"command":"EMERGENCY_SHUTDOWN"}'.hex(),
        'sig':       'deadbeef' * 16,  # חתימה מזויפת
        'encrypted': False,
    }
    attacker.send(fake_msg)
    time.sleep(2)

    assert len(invalid_sig_events) > 0, "חתימה מזויפת לא זוהתה!"
    print(f"{PASS} חתימה מזויפת זוהתה ונדחתה")

    # ודא שהפקודה לא בוצעה
    logs = db.get_event_log(limit=20)
    shutdown_logs = [l for l in logs if 'SHUTDOWN' in l.get('details', '')]
    assert len(shutdown_logs) == 0, "פקודה מזויפת בוצעה!"
    print(f"{PASS} פקודת SHUTDOWN המזויפת לא בוצעה")

    attacker.stop()
    sat.stop()
    gs.stop()
    time.sleep(0.3)


# ════════════════════════════════════════════════════════════════════════════════
# הרצה ראשית
# ════════════════════════════════════════════════════════════════════════════════
if __name__ == '__main__':
    print("=" * 60)
    print("בדיקות אינטגרציה - TCP + ריבוי לקוחות")
    print("=" * 60)

    tests = [
        ("TCP בסיסי",               test_basic_tcp),
        ("ריבוי לקוחות (5)",        test_multiple_clients),
        ("Rate Limiter (DDOS)",      test_rate_limiter),
        ("אינטגרציה מלאה",          test_full_integration),
        ("Store-and-Forward",        test_store_and_forward),
        ("ריבוי לווייניים (3)",      test_multi_satellite),
        ("אימות חתימה (זיוף)",       test_signature_verification),
    ]

    passed, failed = 0, 0
    for name, fn in tests:
        try:
            fn()
            passed += 1
        except AssertionError as e:
            print(f"{FAIL} {name}: {e}")
            failed += 1
        except Exception as e:
            import traceback
            print(f"{FAIL} {name}: {e}")
            traceback.print_exc()
            failed += 1

    print("\n" + "=" * 60)
    print(f"תוצאות: {passed}/{passed+failed} עברו")
    print("=" * 60)
    sys.exit(0 if failed == 0 else 1)
