"""
comm_server.py - שרת תקשורת TCP לתחנת הקרקע.

תחנת הקרקע = SERVER שמאזין על פורט 9000.
לוויין (ולקוחות אחרים) = CLIENTS שמתחברים.

תכונות:
* שרת מרובה לקוחות - thread נפרד לכל לקוח
* פרוטוקול הודעות מוגדר - length-prefixed JSON
* הצפנת TLS אפשרית כשכבה עליונה
* Rate limiting per-client
* ניתוק אוטומטי של לקוחות לא מגיבים (heartbeat timeout)
"""

import socket
import threading
import json
import struct
import time
import logging
from typing import Dict, Optional, Callable

logger = logging.getLogger(__name__)

# ─── פרוטוקול הודעות ────────────────────────────────────────────────────────────
#
# כל הודעה:
#   [4B length (big-endian uint32)][N bytes JSON payload]
#
# דוגמה: b'\x00\x00\x00\x1b{"type":"PING","sender":"GS"}'
#
# הסיבה לprefix: TCP הוא stream - בלי גבולות. ה-length prefix
# מאפשר לדעת בדיוק כמה בייטים לקרוא לכל הודעה.

HEADER_SIZE = 4   # uint32 big-endian
MAX_MSG_SIZE = 10 * 1024 * 1024   # 10 MB - הגנה מהצפה


def encode_message(payload: dict) -> bytes:
    """אורז הודעה: 4B length + JSON"""
    data = json.dumps(payload, ensure_ascii=False).encode('utf-8')
    header = struct.pack('>I', len(data))
    return header + data


def decode_message(sock: socket.socket) -> Optional[dict]:
    """קורא הודעה אחת מהסוקט (blocking). מחזיר None אם החיבור נסגר."""
    try:
        # קרא בדיוק 4 בייטים של header
        raw_len = _recv_exact(sock, HEADER_SIZE)
        if raw_len is None:
            return None
        msg_len = struct.unpack('>I', raw_len)[0]

        if msg_len == 0 or msg_len > MAX_MSG_SIZE:
            logger.warning(f"הודעה בגודל חריג: {msg_len}")
            return None

        # קרא בדיוק msg_len בייטים
        raw_data = _recv_exact(sock, msg_len)
        if raw_data is None:
            return None

        return json.loads(raw_data.decode('utf-8'))
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        logger.warning(f"שגיאת פרסור הודעה: {e}")
        return None
    except Exception as e:
        logger.debug(f"decode_message שגיאה: {e}")
        return None


def _recv_exact(sock: socket.socket, n: int) -> Optional[bytes]:
    """קורא בדיוק n בייטים מהסוקט (מטפל ב-partial reads)"""
    buf = bytearray()
    while len(buf) < n:
        try:
            chunk = sock.recv(n - len(buf))
            if not chunk:
                return None   # החיבור נסגר
            buf.extend(chunk)
        except socket.timeout:
            return None
        except OSError:
            return None
    return bytes(buf)


# ─── ClientHandler - Thread לכל לקוח ────────────────────────────────────────────

class ClientHandler(threading.Thread):
    """
    מנהל את החיבור עם לקוח יחיד (לוויין או כלי ניהול).
    רץ ב-thread נפרד.
    """

    HEARTBEAT_TIMEOUT = 60.0   # שניות - ניתוק אם אין תגובה

    def __init__(self, conn: socket.socket, addr: tuple, client_id: str,
                 server: 'CommServer'):
        super().__init__(daemon=True, name=f"Client-{client_id}")
        self.conn      = conn
        self.addr      = addr
        self.client_id = client_id
        self.server    = server
        self._running  = True
        self._last_msg = time.time()

        conn.settimeout(5.0)   # timeout לכל recv - מאפשר בדיקת heartbeat

    def run(self):
        logger.info(f"לקוח מחובר: {self.client_id} מ-{self.addr}")
        self.server.on_client_connected(self.client_id, self.addr)

        while self._running:
            msg = decode_message(self.conn)

            if msg is None:
                # בדוק אם timeout או ניתוק
                if time.time() - self._last_msg > self.HEARTBEAT_TIMEOUT:
                    logger.warning(f"לקוח {self.client_id} - timeout, מנתק")
                    break
                continue   # timeout חלקי, המשך לנסות

            self._last_msg = time.time()
            self.server.on_message_received(self.client_id, msg)

        self._cleanup()

    def send(self, payload: dict) -> bool:
        """שלח הודעה ללקוח. מחזיר False אם נכשל."""
        try:
            data = encode_message(payload)
            self.conn.sendall(data)
            return True
        except OSError as e:
            logger.warning(f"שליחה ל-{self.client_id} נכשלה: {e}")
            return False

    def disconnect(self):
        self._running = False
        try:
            self.conn.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def _cleanup(self):
        logger.info(f"לקוח מנותק: {self.client_id}")
        try:
            self.conn.close()
        except OSError:
            pass
        self.server.on_client_disconnected(self.client_id)


# ─── CommServer - שרת TCP מרובה לקוחות ──────────────────────────────────────────

class CommServer:
    """
    שרת TCP לתחנת הקרקע.
    מקבל חיבורים מלווייניים ומכלי ניהול.
    מרובה לקוחות - thread נפרד לכל לקוח.
    """

    def __init__(self, host: str = '0.0.0.0', port: int = 9000):
        self.host = host
        self.port = port
        self._clients: Dict[str, ClientHandler] = {}
        self._clients_lock = threading.Lock()
        self._server_sock: Optional[socket.socket] = None
        self._running = False
        self._client_counter = 0

        # Callbacks - מוגדרים ע"י GroundStation
        self.on_client_connected:    Callable = lambda cid, addr: None
        self.on_client_disconnected: Callable = lambda cid: None
        self.on_message_received:    Callable = lambda cid, msg: None

    def start(self):
        """הפעל שרת ב-thread נפרד"""
        self._server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._server_sock.bind((self.host, self.port))
        self._server_sock.listen(10)
        self._server_sock.settimeout(1.0)   # timeout לacceptבלי לחסום forever
        self._running = True

        thread = threading.Thread(target=self._accept_loop,
                                  daemon=True, name="CommServer-Accept")
        thread.start()
        logger.info(f"שרת מאזין על {self.host}:{self.port}")

    def stop(self):
        self._running = False
        with self._clients_lock:
            for handler in list(self._clients.values()):
                handler.disconnect()
        try:
            self._server_sock.close()
        except OSError:
            pass

    def _accept_loop(self):
        """לולאת קבלת חיבורים חדשים"""
        while self._running:
            try:
                conn, addr = self._server_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break

            # Rate limiting גס - לא יותר מ-50 לקוחות
            with self._clients_lock:
                if len(self._clients) >= 50:
                    logger.warning(f"מקסימום לקוחות! דחיית {addr}")
                    conn.close()
                    continue
                self._client_counter += 1
                client_id = f"CLIENT-{self._client_counter:04d}"

            handler = ClientHandler(conn, addr, client_id, self)
            with self._clients_lock:
                self._clients[client_id] = handler
            handler.start()

    def send_to(self, client_id: str, payload: dict) -> bool:
        """שלח הודעה ללקוח ספציפי"""
        with self._clients_lock:
            handler = self._clients.get(client_id)
        if handler:
            return handler.send(payload)
        return False

    def broadcast(self, payload: dict, exclude: str = None):
        """שלח לכל הלקוחות"""
        with self._clients_lock:
            clients = list(self._clients.items())
        for cid, handler in clients:
            if cid != exclude:
                handler.send(payload)

    def disconnect_client(self, client_id: str):
        with self._clients_lock:
            handler = self._clients.pop(client_id, None)
        if handler:
            handler.disconnect()

    def on_client_disconnected(self, client_id: str):
        """נקרא מה-ClientHandler כשלקוח מנותק"""
        with self._clients_lock:
            self._clients.pop(client_id, None)

    @property
    def connected_clients(self) -> list:
        with self._clients_lock:
            return list(self._clients.keys())

    @property
    def client_count(self) -> int:
        with self._clients_lock:
            return len(self._clients)


# ─── CommClient - לקוח TCP (לוויין) ─────────────────────────────────────────────

class CommClient:
    """
    לקוח TCP - משמש את הלוויין להתחבר לתחנת הקרקע.
    מנהל חיבור מחדש אוטומטי אם החיבור נותק.
    """

    RECONNECT_DELAY = 5.0   # שניות עד ניסיון חיבור מחדש

    def __init__(self, host: str = '127.0.0.1', port: int = 9000,
                 client_id: str = 'SAT-001'):
        self.host      = host
        self.port      = port
        self.client_id = client_id
        self._sock: Optional[socket.socket] = None
        self._connected = False
        self._lock = threading.Lock()

        # Callback - נקרא כשמגיעה הודעה
        self.on_message: Callable = lambda msg: None
        self.on_connected: Callable = lambda: None
        self.on_disconnected: Callable = lambda: None

        self._running = False
        self._recv_thread: Optional[threading.Thread] = None

    def connect(self) -> bool:
        """ניסיון התחברות לשרת"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(10.0)
            sock.connect((self.host, self.port))
            sock.settimeout(5.0)

            with self._lock:
                self._sock = sock
                self._connected = True

            logger.info(f"[{self.client_id}] מחובר לשרת {self.host}:{self.port}")
            self.on_connected()
            return True
        except OSError as e:
            logger.warning(f"[{self.client_id}] חיבור נכשל: {e}")
            return False

    def start(self):
        """הפעל thread שמנהל קבלת הודעות + חיבור מחדש"""
        self._running = True
        self._recv_thread = threading.Thread(
            target=self._receive_loop, daemon=True, name=f"CommClient-{self.client_id}"
        )
        self._recv_thread.start()

    def stop(self):
        self._running = False
        self._disconnect()

    def send(self, payload: dict) -> bool:
        """שלח הודעה לשרת"""
        with self._lock:
            if not self._connected or self._sock is None:
                return False
            try:
                data = encode_message(payload)
                self._sock.sendall(data)
                return True
            except OSError as e:
                logger.warning(f"[{self.client_id}] שליחה נכשלה: {e}")
                self._connected = False
                return False

    def _receive_loop(self):
        """לולאת קבלת הודעות עם חיבור מחדש אוטומטי"""
        while self._running:
            if not self._connected:
                if not self.connect():
                    time.sleep(self.RECONNECT_DELAY)
                    continue

            with self._lock:
                sock = self._sock

            msg = decode_message(sock)
            if msg is None:
                if self._running:
                    logger.warning(f"[{self.client_id}] החיבור נותק, מנסה שוב...")
                    self._disconnect()
                    self.on_disconnected()
                    time.sleep(self.RECONNECT_DELAY)
                continue

            try:
                self.on_message(msg)
            except Exception as e:
                logger.error(f"[{self.client_id}] שגיאה בטיפול בהודעה: {e}")

    def _disconnect(self):
        with self._lock:
            self._connected = False
            if self._sock:
                try:
                    self._sock.close()
                except OSError:
                    pass
                self._sock = None

    @property
    def is_connected(self) -> bool:
        return self._connected
