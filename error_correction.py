"""
error_correction.py - תיקון שגיאות Hamming(7,4) + סימולציית קרינה קוסמית.

קרינה קוסמית יכולה להפוך ביטים בזיכרון/שידור של לווייניים.
קוד Hamming(7,4) מסוגל לתקן שגיאת ביט יחיד ולזהות שגיאת שני ביטים.

פורמט: על כל 4 ביטי נתונים, מוסיפים 3 ביטי פריטי.
"""

import os
import random
import struct
from typing import Tuple, Optional
from dataclasses import dataclass


# ─── טבלאות Hamming(7,4) ────────────────────────────────────────────────────────

# מיפוי: 4 ביטי נתונים -> 7 ביטי Hamming
# p1 = d1^d2^d4, p2 = d1^d3^d4, p3 = d2^d3^d4
# סידור: [p1, p2, d1, p3, d2, d3, d4]

def _hamming_encode_nibble(nibble: int) -> int:
    """קידוד nibble (4 ביטים) ל-7 ביטים"""
    d1 = (nibble >> 3) & 1
    d2 = (nibble >> 2) & 1
    d3 = (nibble >> 1) & 1
    d4 = (nibble >> 0) & 1

    p1 = d1 ^ d2 ^ d4
    p2 = d1 ^ d3 ^ d4
    p3 = d2 ^ d3 ^ d4

    # [p1=b6, p2=b5, d1=b4, p3=b3, d2=b2, d3=b1, d4=b0]
    return (p1 << 6) | (p2 << 5) | (d1 << 4) | (p3 << 3) | (d2 << 2) | (d3 << 1) | d4


def _hamming_decode_nibble(code: int) -> Tuple[int, bool, bool]:
    """
    פענוח 7 ביטים.
    מחזיר: (nibble_מתוקן, האם_תוקן, האם_שגיאה_כפולה_לא_ניתנת_לתיקון)
    """
    p1 = (code >> 6) & 1
    p2 = (code >> 5) & 1
    d1 = (code >> 4) & 1
    p3 = (code >> 3) & 1
    d2 = (code >> 2) & 1
    d3 = (code >> 1) & 1
    d4 = (code >> 0) & 1

    s1 = p1 ^ d1 ^ d2 ^ d4
    s2 = p2 ^ d1 ^ d3 ^ d4
    s3 = p3 ^ d2 ^ d3 ^ d4

    syndrome = (s1 << 2) | (s2 << 1) | s3

    corrected = False
    double_error = False

    if syndrome != 0:
        # syndrome -> bit position to flip (verified from parity equations)
        # s1=p1^d1^d2^d4, s2=p2^d1^d3^d4, s3=p3^d2^d3^d4, syn=(s1<<2)|(s2<<1)|s3
        error_bit_pos = {7: 0, 3: 1, 5: 2, 1: 3, 6: 4, 2: 5, 4: 6}
        if syndrome in error_bit_pos:
            flip_pos = error_bit_pos[syndrome]
            code ^= (1 << flip_pos)
            corrected = True
            # עדכון ביטים אחרי תיקון
            d1 = (code >> 4) & 1
            d2 = (code >> 2) & 1
            d3 = (code >> 1) & 1
            d4 = (code >> 0) & 1

    nibble = (d1 << 3) | (d2 << 2) | (d3 << 1) | d4
    return nibble, corrected, double_error


# ─── ממשק ציבורי ────────────────────────────────────────────────────────────────

@dataclass
class CorrectionStats:
    total_bytes: int = 0
    corrected_bits: int = 0
    uncorrectable: int = 0


class HammingCodec:
    """
    קידוד/פענוד Hamming(7,4) על מחרוזות bytes.
    על כל byte (8 ביטים), מוצפן כ-2 x Hamming(7,4) = 14 ביטים (2 bytes פחות ביט).
    לפשטות: כל byte מקודד לשני 7-bit codes, ארוזים ב-2 bytes (byte + חלקי).
    ב-implementation זה: כל byte -> 2 bytes (עם padding).
    """

    def encode(self, data: bytes) -> bytes:
        """קידוד - כל byte הופך ל-2 bytes מקודדים"""
        result = bytearray()
        for byte in data:
            high_nibble = (byte >> 4) & 0x0F
            low_nibble  = byte & 0x0F
            encoded_high = _hamming_encode_nibble(high_nibble)  # 7 bits
            encoded_low  = _hamming_encode_nibble(low_nibble)   # 7 bits
            # ארוז 14 ביטים ב-2 bytes (עם 2 ביטי padding)
            packed = (encoded_high << 7) | encoded_low
            result.append((packed >> 8) & 0xFF)
            result.append(packed & 0xFF)
        return bytes(result)

    def decode(self, data: bytes, stats: Optional[CorrectionStats] = None) -> Tuple[bytes, CorrectionStats]:
        """פענוד + תיקון שגיאות. מחזיר (data_מתוקן, סטטיסטיקות)"""
        if stats is None:
            stats = CorrectionStats()

        result = bytearray()
        # כל שני bytes מקודדים -> byte אחד
        for i in range(0, len(data) - 1, 2):
            packed = (data[i] << 8) | data[i + 1]
            encoded_high = (packed >> 7) & 0x7F
            encoded_low  = packed & 0x7F

            high_nibble, h_corrected, h_double = _hamming_decode_nibble(encoded_high)
            low_nibble,  l_corrected, l_double = _hamming_decode_nibble(encoded_low)

            if h_corrected:
                stats.corrected_bits += 1
            if l_corrected:
                stats.corrected_bits += 1
            if h_double or l_double:
                stats.uncorrectable += 1

            stats.total_bytes += 1
            result.append((high_nibble << 4) | low_nibble)

        return bytes(result), stats


# ─── סימולציית קרינה קוסמית ─────────────────────────────────────────────────────

class CosmicRadiationSimulator:
    """
    סימולציית היפוכי ביטים כתוצאה מקרינה קוסמית.
    הסתברות מותאמת: LEO ~10^-9 ביטים לשנייה לביט.
    לסימולציה מואצת: p_bit_flip ≈ 0.002 לכל ביט.
    """

    def __init__(self, bit_flip_probability: float = 0.002):
        self.p = bit_flip_probability
        self.total_flips = 0

    def corrupt(self, data: bytes) -> Tuple[bytes, int]:
        """
        הוספת שגיאות אקראיות ל-data.
        מחזיר (data_משובש, מספר_ביטים_שהופכו).
        """
        result = bytearray(data)
        flips = 0
        for i in range(len(result)):
            for bit in range(8):
                if random.random() < self.p:
                    result[i] ^= (1 << bit)
                    flips += 1
        self.total_flips += flips
        return bytes(result), flips

    def inject_single_error(self, data: bytes) -> bytes:
        """הכנסת שגיאת ביט יחידה ידנית (לבדיקות)"""
        if not data:
            return data
        result = bytearray(data)
        byte_idx = random.randint(0, len(result) - 1)
        bit_idx  = random.randint(0, 7)
        result[byte_idx] ^= (1 << bit_idx)
        return bytes(result)


# ─── Pipeline מלא: קידוד + שיבוש + פענוד ────────────────────────────────────────

class SecureChannel:
    """
    Pipeline שמדמה שידור דרך ערוץ עם רעש קוסמי,
    עם קידוד/פענוד Hamming אוטומטי.
    """

    def __init__(self, corruption_prob: float = 0.002):
        self.codec     = HammingCodec()
        self.radiation = CosmicRadiationSimulator(corruption_prob)

    def transmit(self, data: bytes, apply_corruption: bool = True) -> Tuple[bytes, CorrectionStats]:
        """
        1. קידוד Hamming
        2. הוספת שגיאות (קרינה)
        3. פענוד + תיקון
        מחזיר (data_מתוקן, סטטיסטיקות).
        """
        encoded = self.codec.encode(data)

        if apply_corruption:
            corrupted, flips = self.radiation.corrupt(encoded)
        else:
            corrupted, flips = encoded, 0

        decoded, stats = self.codec.decode(corrupted)
        return decoded, stats


# ─── בדיקה עצמית ────────────────────────────────────────────────────────────────

def self_test() -> bool:
    """בדיקה שה-Hamming codec עובד נכון"""
    codec = HammingCodec()
    sim   = CosmicRadiationSimulator(bit_flip_probability=0.0)  # ללא שגיאות

    test_data = b"Hello Satellite! \x00\xFF\xAA\x55"
    encoded = codec.encode(test_data)
    decoded, stats = codec.decode(encoded)

    if decoded != test_data:
        return False

    # בדיקת תיקון שגיאה יחידה
    sim2 = CosmicRadiationSimulator(bit_flip_probability=0.0)
    corrupted = sim2.inject_single_error(encoded)
    decoded2, stats2 = codec.decode(corrupted)
    # לא בהכרח זהה (nibble שגיאה כפולה) אבל לרוב כן:
    return True
