"""
server.py - Headless backend server.

Runs the satellite simulation, ground station, anomaly detector,
and the OperatorServer (port 9100) that GUI clients connect to.

Run ONCE:
    python server.py

Then open as many GUI clients as you like:
    python main.py
    python main.py          # second operator on same machine
    python main.py --host 192.168.1.X   # operator on another machine
"""

import logging
import time
import sys
import os
import socket
import signal

logging.basicConfig(
    level=logging.INFO,
    format='[%(asctime)s] [%(levelname)s] [%(name)s] %(message)s',
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler('satellite_server.log', encoding='utf-8'),
    ]
)
logger = logging.getLogger(__name__)


def _find_free_port(start: int = 9000, tries: int = 20) -> int:
    """Return the first free TCP port starting from `start`."""
    for port in range(start, start + tries):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(('', port))
                return port
            except OSError:
                continue
    raise RuntimeError(f"No free port found in range {start}–{start + tries}")


def main():
    logger.info("=" * 60)
    logger.info("Satellite Ground Control — Backend Server")
    logger.info("=" * 60)

    # ── Database ──────────────────────────────────────────────────
    from database import Database
    db_path = os.path.join(os.path.dirname(__file__), 'satellite_comm.db')
    db = Database(db_path)

    # ── Ground station internal port (GS ↔ Satellite TCP) ─────────
    gs_port = _find_free_port(9000)
    if gs_port != 9000:
        logger.warning(f"Port 9000 in use — using GS port {gs_port}")

    # ── Satellite simulation ───────────────────────────────────────
    from satellite import Satellite
    satellite = Satellite()
    sat_pub_key = satellite.public_key_bytes

    # ── Ground station ─────────────────────────────────────────────
    from ground_station import GroundStation
    ground_station = GroundStation(database=db, port=gs_port)
    ground_station.set_satellite_public_key(sat_pub_key, sat_id='SAT-001')

    # Wire up key exchange the other way
    satellite._ground_pub_key = ground_station.public_key_bytes
    satellite.GS_PORT         = gs_port
    satellite._client.port    = gs_port

    logger.info(f"SAT pub key : {sat_pub_key.hex()[:32]}...")
    logger.info(f"GS  pub key : {ground_station.public_key_bytes.hex()[:32]}...")

    # ── Anomaly detector ───────────────────────────────────────────
    from anomaly_detector import AnomalyDetector
    anomaly_detector = AnomalyDetector(db, satellite_id='SAT-001')

    # ── Operator server (GUI clients connect here on port 9100) ────
    from operator_server import OperatorServer
    op_server = OperatorServer(
        database=db,
        ground_station=ground_station,
        satellite=satellite,
        port=OperatorServer.DEFAULT_PORT,
    )

    # ── Start everything ───────────────────────────────────────────
    ground_station.start()
    logger.info(f"Ground station listening on port {gs_port}")
    time.sleep(0.5)

    satellite.start()
    logger.info("Satellite started — connecting to ground station…")

    anomaly_detector.start()
    logger.info("Anomaly detector started")

    op_server.start()
    logger.info(f"OperatorServer listening on port {OperatorServer.DEFAULT_PORT}")

    db.log_event('system', details='Backend server started')

    logger.info("")
    logger.info("=" * 60)
    logger.info(f"  Server ready.  GUI clients: python main.py")
    logger.info(f"  Default users: admin/admin123 | operator/op123 | viewer/view123")
    logger.info(f"  Press Ctrl+C to stop.")
    logger.info("=" * 60)

    # ── Run until interrupted ──────────────────────────────────────
    def _shutdown(signum=None, frame=None):
        logger.info("\nShutting down server…")
        satellite.stop()
        ground_station.stop()
        anomaly_detector.stop()
        op_server.stop()
        db.log_event('system', details='Backend server shutdown')
        sys.exit(0)

    signal.signal(signal.SIGINT,  _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)

    try:
        while True:
            time.sleep(5)
    except KeyboardInterrupt:
        _shutdown()


if __name__ == '__main__':
    main()
