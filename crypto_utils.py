"""
crypto_utils.py - כלי הצפנה וחתימה דיגיטלית.

* ECDH (X25519)       - החלפת מפתחות Diffie-Hellman אליפטי
* Ed25519             - חתימה וזיהוי דיגיטלי
* AES-256-GCM         - הצפנה סימטרית מאומתת
* HKDF-SHA256         - גזירת מפתח הפגישה מ-DH
"""

import os
import json
import hashlib
from typing import Optional, Tuple

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidSignature


# ─── ECDH - החלפת מפתחות ────────────────────────────────────────────────────────

class ECDHSession:
    """
    מנהל פגישת ECDH (X25519).
    כל צד יוצר private key, מחליף public key, ומגזיר session key משותף.
    """

    def __init__(self):
        self._private_key: X25519PrivateKey = X25519PrivateKey.generate()
        self._session_key: Optional[bytes] = None
        self._key_id: str = os.urandom(4).hex()  # מזהה ייחודי לפגישה

    @property
    def public_key_bytes(self) -> bytes:
        return self._private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

    @property
    def key_id(self) -> str:
        return self._key_id

    @property
    def session_key(self) -> Optional[bytes]:
        return self._session_key

    def compute_shared_key(self, peer_public_bytes: bytes, info: bytes = b'satellite-comm-v1') -> bytes:
        """
        חישוב מפתח משותף מה-public key של הצד השני.
        משתמש ב-HKDF לגזירת מפתח 32 בייט נקי.
        """
        peer_pub = X25519PublicKey.from_public_bytes(peer_public_bytes)
        raw_shared = self._private_key.exchange(peer_pub)

        self._session_key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=info,
        ).derive(raw_shared)
        return self._session_key

    def rotate(self) -> 'ECDHSession':
        """יוצר פגישה חדשה (החלפת מפתחות מחדש - נגד תוקפים)"""
        return ECDHSession()


# ─── Ed25519 - חתימה דיגיטלית ──────────────────────────────────────────────────

class DigitalSigner:
    """
    זוג מפתחות Ed25519 לחתימה וזיהוי.
    הלוויין מחזיק private key; תחנת הקרקע מכירה את ה-public key שלו ולהיפך.
    """

    def __init__(self, private_key: Optional[Ed25519PrivateKey] = None):
        if private_key is None:
            self._private_key = Ed25519PrivateKey.generate()
        else:
            self._private_key = private_key
        self._public_key = self._private_key.public_key()

    @property
    def public_key_bytes(self) -> bytes:
        return self._public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

    def sign(self, data: bytes) -> bytes:
        return self._private_key.sign(data)

    def verify(self, signature: bytes, data: bytes) -> bool:
        """אימות חתימה עם ה-public key של ה-instance"""
        try:
            self._public_key.verify(signature, data)
            return True
        except InvalidSignature:
            return False

    @staticmethod
    def verify_with_public_bytes(public_key_bytes: bytes, signature: bytes, data: bytes) -> bool:
        """אימות חתימה עם public key מסופק כ-bytes"""
        try:
            pub = Ed25519PublicKey.from_public_bytes(public_key_bytes)
            pub.verify(signature, data)
            return True
        except (InvalidSignature, ValueError):
            return False

    def export_private_pem(self) -> bytes:
        return self._private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )

    @classmethod
    def from_private_pem(cls, pem: bytes) -> 'DigitalSigner':
        key = serialization.load_pem_private_key(pem, password=None)
        return cls(private_key=key)


# ─── AES-256-GCM - הצפנה סימטרית ──────────────────────────────────────────────

class AESEncryptor:
    """
    הצפנה וסידור-הצפנה של הודעות עם AES-256-GCM.
    GCM מספק גם סודיות וגם אותנטיקציה (AEAD).
    """

    def __init__(self, key: bytes):
        if len(key) != 32:
            raise ValueError("AES-256 requires 32-byte key")
        self._key = key
        self._aesgcm = AESGCM(key)

    def encrypt(self, plaintext: bytes, aad: Optional[bytes] = None) -> Tuple[bytes, bytes]:
        """
        מחזיר (nonce, ciphertext+tag).
        aad = Associated Authenticated Data (header שלא מוצפן אבל מאומת).
        """
        nonce = os.urandom(12)  # 96-bit nonce ל-GCM
        ciphertext = self._aesgcm.encrypt(nonce, plaintext, aad)
        return nonce, ciphertext

    def decrypt(self, nonce: bytes, ciphertext: bytes, aad: Optional[bytes] = None) -> Optional[bytes]:
        """מחזיר plaintext, או None אם האימות נכשל (נתונים שובשו/זויפו)"""
        try:
            return self._aesgcm.decrypt(nonce, ciphertext, aad)
        except Exception:
            return None

    def update_key(self, new_key: bytes):
        """עדכון מפתח לאחר החלפת DH חדשה"""
        if len(new_key) != 32:
            raise ValueError("AES-256 requires 32-byte key")
        self._key = new_key
        self._aesgcm = AESGCM(new_key)

    @property
    def key(self) -> bytes:
        return self._key


# ─── כלי עזר ───────────────────────────────────────────────────────────────────

def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_bytes(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    import hmac
    return hmac.new(key, data, hashlib.sha256).digest()


def verify_firmware_hash(firmware_bytes: bytes, expected_hex: str) -> bool:
    """בדיקת תקינות קושחה עם SHA-256"""
    actual = sha256_hex(firmware_bytes)
    return actual.lower() == expected_hex.lower()


def derive_key_from_password(password: str, salt: bytes) -> bytes:
    """גזירת מפתח AES מסיסמה (לא מומלץ לשימוש ייצורי - bcrypt עדיף)"""
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=100_000,
    )
    return kdf.derive(password.encode())
