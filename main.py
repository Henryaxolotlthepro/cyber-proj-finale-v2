"""
main.py - Satellite Ground Control launcher.

  Mode A — single process (everything in one terminal, like before):
      python main.py

  Mode B — client only (server already running in another terminal):
      python server.py          # terminal 1 — run once
      python main.py            # terminal 2, 3, … as many as you like
      python main.py --host 192.168.1.X   # remote server

In Mode A the script starts the full backend automatically, then opens
the GUI.  In Mode B it just connects to the already-running server.
The --standalone flag forces Mode A even if a server is reachable.
"""

import logging
import tkinter as tk
import sys
import os
import argparse
import socket

logging.basicConfig(
    level=logging.INFO,
    format='[%(asctime)s] [%(levelname)s] [%(name)s] %(message)s',
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler('satellite_client.log', encoding='utf-8'),
    ]
)
logger = logging.getLogger(__name__)

OP_PORT = 9100   # OperatorServer port


def _server_reachable(host: str, port: int, timeout: float = 1.0) -> bool:
    """Return True if something is already listening on host:port."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _start_embedded_backend(op_port: int):
    """Start GS + satellite + anomaly detector + OperatorServer in-process.

    Returns the satellite, ground_station, anomaly_detector, op_server objects
    so the caller can shut them down on exit.
    """
    import time

    from database import Database
    db_path = os.path.join(os.path.dirname(__file__), 'satellite_comm.db')
    db = Database(db_path)

    # Find a free port for the internal GS ↔ Satellite TCP link
    def _free_port(start=9000, tries=20):
        for p in range(start, start + tries):
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                try:
                    s.bind(('', p))
                    return p
                except OSError:
                    continue
        raise RuntimeError("No free port found")

    gs_port = _free_port(9000)

    from satellite import Satellite
    satellite = Satellite()

    from ground_station import GroundStation
    ground_station = GroundStation(database=db, port=gs_port)
    ground_station.set_satellite_public_key(satellite.public_key_bytes, sat_id='SAT-001')
    satellite._ground_pub_key = ground_station.public_key_bytes
    satellite.GS_PORT         = gs_port
    satellite._client.port    = gs_port

    from anomaly_detector import AnomalyDetector
    anomaly_detector = AnomalyDetector(db, satellite_id='SAT-001')

    from operator_server import OperatorServer
    op_server = OperatorServer(database=db,
                               ground_station=ground_station,
                               satellite=satellite,
                               port=op_port)

    ground_station.start()
    logger.info(f"[embedded] Ground station on port {gs_port}")
    time.sleep(0.4)

    satellite.start()
    logger.info("[embedded] Satellite started")

    anomaly_detector.start()
    logger.info("[embedded] Anomaly detector started")

    op_server.start()
    logger.info(f"[embedded] OperatorServer on port {op_port}")

    return db, satellite, ground_station, anomaly_detector, op_server


def main():
    parser = argparse.ArgumentParser(
        description='Satellite Ground Control')
    parser.add_argument('--host', default='127.0.0.1',
                        help='Server host (default: 127.0.0.1)')
    parser.add_argument('--port', type=int, default=OP_PORT,
                        help=f'Server port (default: {OP_PORT})')
    parser.add_argument('--standalone', action='store_true',
                        help='Force single-process mode even if a server is running')
    args = parser.parse_args()

    logger.info("=" * 60)
    logger.info("Satellite Ground Control System")
    logger.info("=" * 60)

    # ── Decide: connect to existing server, or start one embedded ──
    embedded_handles = None

    if args.standalone or not _server_reachable(args.host, args.port):
        logger.info(f"No server found at {args.host}:{args.port} — "
                    "starting embedded backend (single-process mode)")
        try:
            embedded_handles = _start_embedded_backend(args.port)
        except Exception as e:
            logger.error(f"Failed to start embedded backend: {e}")
            _show_error("Startup Failed",
                        f"Could not start the embedded backend:\n\n{e}")
            sys.exit(1)
    else:
        logger.info(f"Found running server at {args.host}:{args.port} — "
                    "connecting as client")

    # ── Local DB for event-log / anomaly / user-management queries ─
    from database import Database
    db_path = os.path.join(os.path.dirname(__file__), 'satellite_comm.db')
    db = Database(db_path)

    # ── Connect OperatorClient ──────────────────────────────────────
    import time
    from operator_client import OperatorClient
    op = OperatorClient(host=args.host, port=args.port)

    for attempt in range(1, 6):
        try:
            op.connect()
            break
        except Exception as e:
            if attempt == 5:
                _show_error("Cannot Connect",
                            f"Could not connect to {args.host}:{args.port}\n\n{e}\n\n"
                            "Try running:  python server.py  first.")
                sys.exit(1)
            logger.warning(f"Connect attempt {attempt} failed, retrying…")
            time.sleep(0.5)

    logger.info(f"Connected to operator server at {args.host}:{args.port}")

    # ── Build GUI ───────────────────────────────────────────────────
    root = tk.Tk()

    from gui_app import SatelliteApp
    SatelliteApp(root, db, op)

    def on_close():
        logger.info("Shutting down…")
        op.disconnect()
        if embedded_handles:
            _db, sat, gs, anom, ops = embedded_handles
            sat.stop()
            gs.stop()
            anom.stop()
            ops.stop()
            _db.log_event('system', details='System shutdown')
        else:
            db.log_event('system', details='GUI client shutdown')
        root.destroy()

    root.protocol("WM_DELETE_WINDOW", on_close)
    logger.info("GUI started — showing login screen")
    root.mainloop()


def _show_error(title: str, message: str):
    r = tk.Tk()
    r.withdraw()
    from tkinter import messagebox
    messagebox.showerror(title, message)
    r.destroy()


if __name__ == '__main__':
    main()
