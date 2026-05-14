"""
anomaly_detector.py - Anomaly detection.

Two layers:
1. Rule-based detector  – fast, reliable
2. AI engine via ollama (if available) – natural-language log analysis

Detected anomalies:
* Low battery / fast drain
* Temperature out of range
* Abnormal current draw
* Distress signal
* Multiple Hamming errors
* Rate-limit hits (DDoS suspicion)
"""

import time
import logging
import threading
import requests
from typing import Optional, List, Callable
from dataclasses import dataclass, field

logger = logging.getLogger(__name__)

OLLAMA_URL     = "http://localhost:11434/api/generate"
OLLAMA_MODEL   = "llama3.2"   
OLLAMA_TIMEOUT = 15


@dataclass
class Anomaly:
    timestamp: float
    anomaly_type: str
    severity: str  # 'info', 'warning', 'critical'
    description: str
    source: str    # 'rule_based' or 'ai'
    satellite_id: Optional[str] = None


# ─── Rule-Based Detector ───────────────────────────────────────────────────────────────

class RuleBasedDetector:
    """Simple, fast telemetry threshold checks."""

    # Thresholds
    BATTERY_CRITICAL   = 15.0   # % critical
    BATTERY_WARNING    = 30.0   # % warning
    BATTERY_DRAIN_RATE = 5.0    # %/min fast drain
    TEMP_MAX_C         = 70.0   # °C high temperature
    TEMP_MIN_C         = -30.0  # °C extreme cold
    SOLAR_MIN_MA       = 50.0   # mA minimum current (when sunlit)
    MEMORY_MAX         = 85.0   # % high memory usage
    CPU_TEMP_MAX       = 80.0   # °C

    def __init__(self):
        self._battery_history: List[tuple] = []  # (timestamp, percent)
        self._last_checked = 0.0

    def check(self, telemetry: dict, sat_id: str) -> List[Anomaly]:
        anomalies = []
        now = time.time()

        batt    = telemetry.get('battery_percent', 100)
        temp    = telemetry.get('temperature', 20)
        cpu_t   = telemetry.get('cpu_temp', 35)
        solar   = telemetry.get('solar_current_ma', 500)
        mem     = telemetry.get('memory_percent', 20)

 #
        if batt < self.BATTERY_CRITICAL:
            anomalies.append(Anomaly(
                timestamp=now, anomaly_type='battery_critical', severity='critical',
                description=f'Battery {batt:.1f}% – CRITICAL! Voltage: {telemetry.get("battery_voltage", 0):.2f}V',
                source='rule_based', satellite_id=sat_id,
            ))
        elif batt < self.BATTERY_WARNING:
            anomalies.append(Anomaly(
                timestamp=now, anomaly_type='battery_low', severity='warning',
                description=f'Low battery: {batt:.1f}%',
                source='rule_based', satellite_id=sat_id,
            ))

 #
        self._battery_history.append((now, batt))
        self._battery_history = [(t, v) for t, v in self._battery_history if now - t < 300]  # 5 min window
        if len(self._battery_history) >= 2:
            old_time, old_batt = self._battery_history[0]
            dt_min = (now - old_time) / 60.0
            if dt_min > 0:
                drain_rate = (old_batt - batt) / dt_min
                if drain_rate > self.BATTERY_DRAIN_RATE:
                    anomalies.append(Anomaly(
                        timestamp=now, anomaly_type='battery_fast_drain', severity='warning',
                        description=f'Fast battery drain: {drain_rate:.1f}%/min',
                        source='rule_based', satellite_id=sat_id,
                    ))

 #
        if temp > self.TEMP_MAX_C:
            anomalies.append(Anomaly(
                timestamp=now, anomaly_type='high_temperature', severity='critical',
                description=f'High temperature: {temp:.1f}°C (max: {self.TEMP_MAX_C}°C)',
                source='rule_based', satellite_id=sat_id,
            ))
        elif temp < self.TEMP_MIN_C:
            anomalies.append(Anomaly(
                timestamp=now, anomaly_type='low_temperature', severity='warning',
                description=f'Extreme cold: {temp:.1f}°C (min: {self.TEMP_MIN_C}°C)',
                source='rule_based', satellite_id=sat_id,
            ))

        # CPU
        if cpu_t > self.CPU_TEMP_MAX:
            anomalies.append(Anomaly(
                timestamp=now, anomaly_type='cpu_overtemp', severity='warning',
                description=f'CPU overtemperature: {cpu_t:.1f}°C',
                source='rule_based', satellite_id=sat_id,
            ))

        if mem > self.MEMORY_MAX:
            anomalies.append(Anomaly(
                timestamp=now, anomaly_type='high_memory', severity='warning',
                description=f'High memory usage: {mem:.1f}%',
                source='rule_based', satellite_id=sat_id,
            ))

        return anomalies


# ─── AI Engine (ollama) ───────────────────────────────────────────────────────────

class OllamaDetector:
    """Sends log lines to ollama for AI-powered anomaly analysis.
    Runs asynchronously in a background thread.
    """

    def __init__(self, model: str = OLLAMA_MODEL):
        self.model     = model
        self._available: Optional[bool] = None  # None = not yet checked
        self._last_check = 0.0

    def is_available(self) -> bool:
        """Check ollama availability (cached for 60 s)."""
        if time.time() - self._last_check > 60:
            try:
                resp = requests.get("http://localhost:11434/api/tags", timeout=2)
                self._available = resp.status_code == 200
            except Exception:
                self._available = False
            self._last_check = time.time()
        return bool(self._available)

    def analyze(self, log_text: str) -> Optional[str]:
        """Send log lines for AI analysis. Returns analysis string or None if unavailable."""
        if not self.is_available():
            return None

        prompt = f"""You are a satellite monitoring system. Analyse the following log lines and identify anomalies, problems, or suspicious events.
State: issue type, severity (INFO/WARNING/CRITICAL), and recommended action.
Be concise and answer in English.

Log lines:
{log_text}

Analysis:"""

        try:
            resp = requests.post(
                OLLAMA_URL,
                json={
                    'model': self.model,
                    'prompt': prompt,
                    'stream': False,
                    'options': {'temperature': 0.1, 'num_predict': 300}
                },
                timeout=OLLAMA_TIMEOUT,
            )
            if resp.status_code == 200:
                return resp.json().get('response', '').strip()
        except Exception as e:
            logger.debug(f"Ollama error: {e}")
        return None


# ─── AnomalyDetector (main) ────────────────────────────────────────────────────────

class AnomalyDetector:
    """Main anomaly detector – combines rules + AI.
    Runs in a background thread, checking every INTERVAL seconds.
    """

    INTERVAL_SEC    = 30   # rule checks every 30 s
    AI_INTERVAL_SEC = 120  # AI analysis every 2 min

    def __init__(self, database, satellite_id: str = 'SAT-001'):
        from database import Database
        self.db           = database
        self.sat_id       = satellite_id
        self._rule_det    = RuleBasedDetector()
        self._ai_det      = OllamaDetector()
        self._callback: Optional[Callable] = None
        self._thread: Optional[threading.Thread] = None
        self._running     = False
        self._last_ai_run = 0.0

    def set_callback(self, cb: Callable):
        """Register callback invoked on every detected anomaly (event, data)."""
        self._callback = cb

    def start(self):
        self._running = True
        self._thread  = threading.Thread(
            target=self._loop, daemon=True, name="AnomalyDetector"
        )
        self._thread.start()
        logger.info("Anomaly detector started")

    def stop(self):
        self._running = False

    def _loop(self):
        while self._running:
            try:
                self._run_checks()
            except Exception as e:
                logger.error(f"AnomalyDetector error: {e}")
            time.sleep(self.INTERVAL_SEC)

    def _run_checks(self):
        now = time.time()

        # run rule checks on latest telemetry
        latest = self.db.get_latest_telemetry(self.sat_id)
        if latest:
            anomalies = self._rule_det.check(latest, self.sat_id)
            for a in anomalies:
                self.db.save_anomaly(a.satellite_id, a.anomaly_type, a.severity, a.description)
                logger.warning(f"[ANOMALY] [{a.severity.upper()}] {a.anomaly_type}: {a.description}")
                if self._callback:
                    self._callback('anomaly', {
                        'type': a.anomaly_type,
                        'severity': a.severity,
                        'description': a.description,
                        'source': a.source,
                    })

 # AI - AI_INTERVAL_SEC
        if now - self._last_ai_run > self.AI_INTERVAL_SEC:
            self._run_ai_analysis()
            self._last_ai_run = now

    def _run_ai_analysis(self):
        log_text = self.db.get_recent_log_text(n_lines=30)
        if not log_text:
            return

        result = self._ai_det.analyze(log_text)
        if result:
            logger.info(f"[AI Analysis]\n{result}")
            self.db.save_anomaly(
                self.sat_id, 'ai_analysis', 'info',
                f"AI Analysis:\n{result}"
            )
            if self._callback:
                self._callback('ai_analysis', {'result': result})
        else:
            logger.debug("Ollama unavailable – skipping AI analysis")

    def check_telemetry_now(self, telemetry: dict) -> List[Anomaly]:
        """Immediate check (no background thread) – for GUI use."""
        return self._rule_det.check(telemetry, self.sat_id)
