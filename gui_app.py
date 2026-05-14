"""
gui_app.py - Tkinter GUI for the Satellite Ground Control Station.

Tabs:
  1. Login
  2. Dashboard
  3. Telemetry Graphs
  4. Commands
  5. Event Log
  6. Anomalies
  7. User Management (Admin only)
"""

import tkinter as tk
from tkinter import ttk, messagebox, simpledialog, filedialog
import threading
import time
import queue
import logging
import os
from typing import Optional, Callable

import matplotlib
matplotlib.use('TkAgg')
import matplotlib.pyplot as plt
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
from matplotlib.figure import Figure
import matplotlib.animation as animation

from dataclasses import dataclass
from database import Database, UserRole
from protocol import SatelliteState, ProtocolConfig


@dataclass
class _ConnectedUser:
    """Lightweight user info returned by the operator server after auth."""
    username: str
    role: UserRole

logger = logging.getLogger(__name__)

# ─── Color Palette (modern dark / mission-control) ────────────────────────────

COLORS = {
    'bg':       '#0f1117',   # deep background
    'surface':  '#1c2333',   # card / panel surface
    'primary':  '#21262d',   # header / nav bar
    'accent':   '#00c9a7',   # teal  – primary action
    'accent2':  '#388bfd',   # blue  – secondary accent
    'text':     '#e6edf3',   # primary text
    'text_dim': '#7d8590',   # muted / secondary text
    'success':  '#3fb950',   # green
    'warning':  '#d29922',   # amber
    'danger':   '#f85149',   # red
    'info':     '#58a6ff',   # light blue
    'sat_in':   '#3fb950',   # satellite in range
    'sat_out':  '#f85149',   # satellite out of range
}

FONT_MAIN  = ('Segoe UI', 10)
FONT_TITLE = ('Segoe UI', 14, 'bold')
FONT_MONO  = ('Consolas', 9)
FONT_BIG   = ('Segoe UI', 24, 'bold')


# ─── Main Application ─────────────────────────────────────────────────────────

class SatelliteApp:
    def __init__(self, root: tk.Tk, db: Database, op_client):
        self.root = root
        self.db   = db
        self.op   = op_client          # OperatorClient — wraps the network link

        self.current_user: Optional[_ConnectedUser] = None
        self._event_queue: queue.Queue = queue.Queue()

        self._setup_root()
        self._build_login()

        # Single callback for ALL events (ground-station + satellite)
        self.op.set_event_callback(self._on_op_event)

        self.root.after(1000, self._periodic_update)

    def _setup_root(self):
        self.root.title("Satellite Ground Control Center")
        self.root.geometry("1280x800")
        self.root.configure(bg=COLORS['bg'])
        self.root.resizable(True, True)
        try:
            self.root.tk.call('tk', 'scaling', 1.2)
        except Exception:
            pass

    # ─── Login ────────────────────────────────────────────────────────────────

    def _build_login(self):
        self._login_frame = tk.Frame(self.root, bg=COLORS['bg'])
        self._login_frame.place(relx=0.5, rely=0.5, anchor='center')

        tk.Label(self._login_frame, text="SATELLITE GROUND CONTROL",
                 font=('Segoe UI', 22, 'bold'), fg=COLORS['accent'], bg=COLORS['bg']).pack(pady=10)
        tk.Label(self._login_frame, text="Secure Mission Operations Center",
                 font=FONT_MAIN, fg=COLORS['text_dim'], bg=COLORS['bg']).pack(pady=2)

        card = tk.Frame(self._login_frame, bg=COLORS['surface'], padx=40, pady=30)
        card.pack(pady=20)

        tk.Label(card, text="Username:", font=FONT_MAIN,
                 fg=COLORS['text'], bg=COLORS['surface']).pack(anchor='w')
        self._username_var = tk.StringVar(value='admin')
        tk.Entry(card, textvariable=self._username_var, font=FONT_MAIN,
                 bg=COLORS['primary'], fg=COLORS['text'], insertbackground='white',
                 relief='flat', width=28).pack(pady=4, ipady=6)

        tk.Label(card, text="Password:", font=FONT_MAIN,
                 fg=COLORS['text'], bg=COLORS['surface']).pack(anchor='w', pady=(8, 0))
        self._password_var = tk.StringVar()
        self._password_entry = tk.Entry(card, textvariable=self._password_var,
                                        show='*', font=FONT_MAIN,
                                        bg=COLORS['primary'], fg=COLORS['text'],
                                        insertbackground='white', relief='flat', width=28)
        self._password_entry.pack(pady=4, ipady=6)
        self._password_entry.bind('<Return>', lambda e: self._do_login())

        self._login_error = tk.Label(card, text='', fg=COLORS['danger'],
                                     bg=COLORS['surface'], font=FONT_MAIN)
        self._login_error.pack()

        tk.Button(card, text="Sign In", font=('Segoe UI', 11, 'bold'),
                  bg=COLORS['accent'], fg='#0f1117', relief='flat',
                  activebackground='#00a98d', cursor='hand2',
                  width=20, command=self._do_login).pack(pady=10, ipady=8)

        tk.Label(card, text="Defaults: admin/admin123  |  operator/op123  |  viewer/view123",
                 font=('Segoe UI', 8), fg=COLORS['text_dim'], bg=COLORS['surface']).pack()

    def _do_login(self):
        username = self._username_var.get().strip()
        password = self._password_var.get()

        if not username or not password:
            self._login_error.config(text="Please enter username and password.")
            return

        if not self.op.is_connected:
            self._login_error.config(
                text="Not connected to server. Is server.py running?")
            return

        # Disable the button while we wait for the server response
        for w in self._login_frame.winfo_children():
            try:
                w.config(state='disabled')
            except Exception:
                pass
        self._login_error.config(text="Authenticating…", fg=COLORS['info'])
        self.root.update_idletasks()

        def _auth_thread():
            ok, result = self.op.authenticate(username, password, timeout=10)
            # Schedule result processing back on the Tk main thread
            if ok:
                self.root.after(0, lambda: self._login_success(username, result))
            else:
                reason = result.get('reason', 'Invalid username or password.')
                self.root.after(0, lambda: self._login_failed(reason))

        threading.Thread(target=_auth_thread, daemon=True,
                         name='LoginAuth').start()

    def _login_success(self, username: str, info: dict):
        """Called on the Tk thread after a successful auth_ok from the server."""
        role_val = info.get('role', 1)
        try:
            role = UserRole(role_val)
        except ValueError:
            role = UserRole.VIEWER
        self.current_user = _ConnectedUser(
            username=info.get('username', username),
            role=role,
        )
        self.db.log_event('login', username=username,
                          details=f'Successful login – role: {role.label}')
        logger.info(f"Login OK: {username} ({role.label})")
        self._login_frame.destroy()
        self._build_main_ui()

    def _login_failed(self, reason: str):
        """Called on the Tk thread after auth_fail from the server."""
        self._login_error.config(text=reason, fg=COLORS['danger'])
        # Re-enable login frame widgets
        for w in self._login_frame.winfo_children():
            try:
                w.config(state='normal')
            except Exception:
                pass
        self.db.log_event('login_failed',
                          username=self._username_var.get().strip(),
                          details=f'Failed login: {reason}', severity='warning')

    # ─── Main UI ──────────────────────────────────────────────────────────────

    def _build_main_ui(self):
        header = tk.Frame(self.root, bg=COLORS['primary'], height=55)
        header.pack(fill='x', side='top')
        header.pack_propagate(False)

        port = self.op.server_port
        self.root.title(f"Satellite Ground Control — {self.op.host}:{port}")
        tk.Label(header, text=f"  ◉  Satellite Ground Control  [{self.op.host}:{port}]",
                 font=FONT_TITLE, fg=COLORS['accent'], bg=COLORS['primary']).pack(side='left', pady=10)

        right = tk.Frame(header, bg=COLORS['primary'])
        right.pack(side='right', padx=15)

        role_color = {UserRole.ADMIN:    COLORS['danger'],
                      UserRole.OPERATOR: COLORS['warning'],
                      UserRole.VIEWER:   COLORS['info']}
        tk.Label(right, text=f"  {self.current_user.username}  [{self.current_user.role.label}]",
                 font=FONT_MAIN, fg=role_color.get(self.current_user.role, COLORS['text']),
                 bg=COLORS['primary']).pack(side='left')
        tk.Button(right, text="Sign Out", font=FONT_MAIN,
                  bg=COLORS['danger'], fg='white', relief='flat', cursor='hand2',
                  command=self._logout).pack(side='left', padx=8, pady=10, ipady=3)

        style = ttk.Style()
        style.theme_use('clam')
        style.configure('Dark.TNotebook', background=COLORS['bg'], borderwidth=0)
        style.configure('Dark.TNotebook.Tab', background=COLORS['surface'],
                        foreground=COLORS['text_dim'], padding=[14, 6], font=FONT_MAIN)
        style.map('Dark.TNotebook.Tab',
                  background=[('selected', COLORS['primary'])],
                  foreground=[('selected', COLORS['accent'])])

        self.notebook = ttk.Notebook(self.root, style='Dark.TNotebook')
        self.notebook.pack(fill='both', expand=True)

        self._build_dashboard_tab()
        self._build_telemetry_tab()
        self._build_commands_tab()
        self._build_log_tab()
        self._build_anomalies_tab()
        if self.current_user.role == UserRole.ADMIN:
            self._build_admin_tab()

        # Populate dashboard log with current status immediately after login
        self.root.after(100, self._post_login_status)

    # ─── Dashboard ────────────────────────────────────────────────────────────

    def _build_dashboard_tab(self):
        frame = tk.Frame(self.notebook, bg=COLORS['bg'])
        self.notebook.add(frame, text="  Dashboard  ")

        # ── Status bar ────────────────────────────────────────────────────────
        bar = tk.Frame(frame, bg=COLORS['primary'], pady=10)
        bar.pack(fill='x')

        tk.Label(bar, text="  🛰  SAT-001",
                 font=('Segoe UI', 13, 'bold'), fg=COLORS['info'],
                 bg=COLORS['primary']).pack(side='left', padx=(10, 5))

        tk.Label(bar, text="│", fg='#444', bg=COLORS['primary']).pack(side='left')

        self._sat_state_label = tk.Label(bar, text="SLEEPING",
                font=('Segoe UI', 11, 'bold'), fg=COLORS['text_dim'],
                bg=COLORS['primary'])
        self._sat_state_label.pack(side='left', padx=8)

        tk.Label(bar, text="│", fg='#444', bg=COLORS['primary']).pack(side='left')

        self._sat_contact_label = tk.Label(bar, text="OUT OF RANGE",
                font=('Segoe UI', 11, 'bold'), fg=COLORS['sat_out'],
                bg=COLORS['primary'])
        self._sat_contact_label.pack(side='left', padx=8)

        self._orbit_var = tk.StringVar(value="Orbit #0")
        tk.Label(bar, textvariable=self._orbit_var,
                 font=('Segoe UI', 9), fg=COLORS['text_dim'],
                 bg=COLORS['primary']).pack(side='right', padx=15)

        self._enc_var = tk.StringVar(value="⚠  Awaiting encryption")
        self._enc_label = tk.Label(bar, textvariable=self._enc_var,
                                   font=('Segoe UI', 9), fg=COLORS['warning'],
                                   bg=COLORS['primary'])
        self._enc_label.pack(side='right', padx=15)

        # ── Live metric tiles ─────────────────────────────────────────────────
        tiles_frame = tk.Frame(frame, bg=COLORS['bg'])
        tiles_frame.pack(fill='x', padx=12, pady=10)

        tile_configs = [
            ('battery_percent',      'Battery',       '%',   COLORS['success']),
            ('temperature',          'Temperature',   '°C',  COLORS['danger']),
            ('altitude_km',          'Altitude',      'km',  COLORS['info']),
            ('solar_current_ma',     'Solar Current', 'mA',  COLORS['warning']),
            ('cpu_temp',             'CPU Temp',      '°C',  '#a29bfe'),
            ('signal_strength_dbm',  'Signal',        'dBm', '#fd79a8'),
        ]
        self._metric_vars = {}
        for key, label, unit, color in tile_configs:
            tile = tk.Frame(tiles_frame, bg=COLORS['surface'], padx=10, pady=8)
            tile.pack(side='left', fill='x', expand=True, padx=3)
            tk.Label(tile, text=label, font=('Segoe UI', 8),
                     fg=COLORS['text_dim'], bg=COLORS['surface']).pack()
            var = tk.StringVar(value="--")
            self._metric_vars[key] = var
            tk.Label(tile, textvariable=var, font=('Segoe UI', 20, 'bold'),
                     fg=color, bg=COLORS['surface']).pack()
            tk.Label(tile, text=unit, font=('Segoe UI', 7),
                     fg=COLORS['text_dim'], bg=COLORS['surface']).pack()

        # Keep old names for any remaining references
        self._batt_var  = self._metric_vars['battery_percent']
        self._temp_var  = self._metric_vars['temperature']
        self._alt_var   = self._metric_vars['altitude_km']

        # ── Middle row ────────────────────────────────────────────────────────
        mid = tk.Frame(frame, bg=COLORS['bg'])
        mid.pack(fill='both', expand=True, padx=12, pady=(0, 10))

        # Left: Quick Actions panel
        qa = tk.Frame(mid, bg=COLORS['surface'], padx=14, pady=12)
        qa.pack(side='left', fill='y', padx=(0, 8))

        tk.Label(qa, text="Quick Actions", font=('Segoe UI', 10, 'bold'),
                 fg=COLORS['text'], bg=COLORS['surface']).pack(anchor='w')
        tk.Frame(qa, bg=COLORS['primary'], height=1).pack(fill='x', pady=(4, 8))

        tk.Button(qa, text="  Ping  ", font=FONT_MAIN,
                  bg=COLORS['primary'], fg=COLORS['text'], relief='flat',
                  cursor='hand2', width=22,
                  command=lambda: self._quick_cmd('PING')
                  ).pack(fill='x', pady=2, ipady=4)

        tk.Button(qa, text="  Request Telemetry  ", font=FONT_MAIN,
                  bg=COLORS['primary'], fg=COLORS['text'], relief='flat',
                  cursor='hand2', width=22,
                  command=lambda: self._quick_cmd('REQUEST_TELEMETRY')
                  ).pack(fill='x', pady=2, ipady=4)

        tk.Button(qa, text="  Wake Up  ", font=FONT_MAIN,
                  bg=COLORS['primary'], fg=COLORS['text'], relief='flat',
                  cursor='hand2', width=22,
                  command=lambda: self._quick_cmd('WAKE_UP')
                  ).pack(fill='x', pady=2, ipady=4)

        # Precision Pointing sub-panel
        tk.Frame(qa, bg=COLORS['accent'], height=1).pack(fill='x', pady=(12, 6))
        tk.Label(qa, text="📷  Point & Capture",
                 font=('Segoe UI', 10, 'bold'), fg=COLORS['accent'],
                 bg=COLORS['surface']).pack(anchor='w')
        tk.Label(qa, text="Send camera coordinates to SAT-001",
                 font=('Segoe UI', 8), fg=COLORS['text_dim'],
                 bg=COLORS['surface']).pack(anchor='w', pady=(0, 6))

        for lbl, default, attr in [("Latitude:", "32.0853", '_dash_lat_var'),
                                    ("Longitude:", "34.7818", '_dash_lon_var')]:
            row = tk.Frame(qa, bg=COLORS['surface'])
            row.pack(fill='x', pady=2)
            tk.Label(row, text=lbl, width=10, anchor='w', font=FONT_MAIN,
                     fg=COLORS['text'], bg=COLORS['surface']).pack(side='left')
            var = tk.StringVar(value=default)
            setattr(self, attr, var)
            tk.Entry(row, textvariable=var, width=12, font=FONT_MONO,
                     bg=COLORS['primary'], fg=COLORS['text'],
                     insertbackground='white', relief='flat'
                     ).pack(side='left', ipady=4)

        tk.Button(qa, text="▶  Send Point & Capture",
                  font=('Segoe UI', 10, 'bold'),
                  bg=COLORS['accent'], fg='#0f1117', relief='flat',
                  cursor='hand2',
                  command=self._dash_precision_pointing
                  ).pack(fill='x', pady=(8, 0), ipady=6)

        # Right: Events log
        log_frame = tk.Frame(mid, bg=COLORS['surface'])
        log_frame.pack(side='right', fill='both', expand=True)

        tk.Label(log_frame, text="Recent Events",
                 font=('Segoe UI', 9, 'bold'), fg=COLORS['text_dim'],
                 bg=COLORS['surface']).pack(anchor='w', padx=10, pady=(8, 2))

        self._dash_log = tk.Text(log_frame, bg=COLORS['bg'], fg=COLORS['text'],
                                 font=FONT_MONO, relief='flat',
                                 state='disabled', wrap='word')
        sb = ttk.Scrollbar(log_frame, orient='vertical', command=self._dash_log.yview)
        self._dash_log.configure(yscrollcommand=sb.set)
        sb.pack(side='right', fill='y')
        self._dash_log.pack(fill='both', expand=True, padx=6, pady=(0, 6))

        self._dash_log.tag_config('critical', foreground=COLORS['danger'])
        self._dash_log.tag_config('warning',  foreground=COLORS['warning'])
        self._dash_log.tag_config('info',     foreground=COLORS['text'])
        self._dash_log.tag_config('success',  foreground=COLORS['success'])

    def _make_card(self, parent, title: str, width: int = None, height: int = None) -> tk.Frame:
        """Return a styled card frame. Caller packs it and adds children to it."""
        card = tk.Frame(parent, bg=COLORS['surface'], padx=10, pady=8,
                        highlightbackground=COLORS['accent2'], highlightthickness=1)
        if width:
            card.configure(width=width)
        if height:
            card.configure(height=height)
        if title:
            tk.Label(card, text=title, font=('Segoe UI', 9, 'bold'),
                     fg=COLORS['text_dim'], bg=COLORS['surface']).pack(anchor='w')
        return card

    # ─── Telemetry Graphs ─────────────────────────────────────────────────────

    # (key, title, y-label with units, line colour)
    PLOT_CONFIGS = [
        ('temperature', 'Temperature',   '°C',   COLORS['danger']),
        ('battery',     'Battery',        '%',    COLORS['success']),
        ('altitude',    'Altitude',       'km',   COLORS['info']),
        ('solar_ma',    'Solar Current',  'mA',   COLORS['warning']),
        ('cpu_temp',    'CPU Temp',       '°C',   '#a29bfe'),
        ('signal',      'Signal Strength','dBm',  '#fd79a8'),
    ]

    def _build_telemetry_tab(self):
        frame = tk.Frame(self.notebook, bg=COLORS['bg'])
        self.notebook.add(frame, text="  Telemetry  ")

        self._telem_start_time = None   # fixed anchor — set on first data point
        self._telem_data = {
            'time':        [],
            'temperature': [],
            'battery':     [],
            'altitude':    [],
            'solar_ma':    [],
            'cpu_temp':    [],
            'signal':      [],
        }

        fig = Figure(figsize=(12, 6), dpi=90, facecolor=COLORS['bg'])
        fig.subplots_adjust(hspace=0.55, wspace=0.42)

        self._axes  = {}
        self._lines = {}

        for i, (key, title, unit, color) in enumerate(self.PLOT_CONFIGS):
            ax = fig.add_subplot(2, 3, i + 1)
            ax.set_facecolor(COLORS['surface'])
            ax.set_title(f"{title} ({unit})", color=COLORS['text'], fontsize=9, pad=4)
            ax.set_ylabel(unit, color=COLORS['text_dim'], fontsize=7)
            ax.set_xlabel("seconds", color=COLORS['text_dim'], fontsize=7)
            ax.tick_params(colors=COLORS['text_dim'], labelsize=7)
            ax.yaxis.label.set_color(COLORS['text_dim'])
            ax.xaxis.label.set_color(COLORS['text_dim'])
            for spine in ax.spines.values():
                spine.set_color(COLORS['primary'])
            ax.grid(True, color=COLORS['primary'], linewidth=0.4, linestyle='--', alpha=0.5)
            line, = ax.plot([], [], color=color, linewidth=1.8)
            self._axes[key]  = ax
            self._lines[key] = line

        self._telem_fig = fig
        canvas = FigureCanvasTkAgg(fig, master=frame)
        self._telem_canvas = canvas
        canvas.get_tk_widget().pack(fill='both', expand=True, padx=10, pady=10)
        canvas.draw()

        # Force redraw whenever this tab is selected
        self.notebook.bind('<<NotebookTabChanged>>', self._on_tab_changed)

    def _on_tab_changed(self, event=None):
        try:
            if hasattr(self, '_telem_canvas'):
                self._telem_canvas.draw()
        except Exception:
            pass

    def _update_telemetry_graphs(self, telem: dict):
        now = telem.get('timestamp', time.time())

        # anchor x=0 to the very first point ever received
        if self._telem_start_time is None:
            self._telem_start_time = now

        self._telem_data['time'].append(now)
        self._telem_data['temperature'].append(telem.get('temperature', 0))
        self._telem_data['battery'].append(telem.get('battery_percent', 0))
        self._telem_data['altitude'].append(telem.get('altitude_km', 0))
        self._telem_data['solar_ma'].append(telem.get('solar_current_ma', 0))
        self._telem_data['cpu_temp'].append(telem.get('cpu_temp', 0))
        self._telem_data['signal'].append(telem.get('signal_strength_dbm', 0))

        xs = [t - self._telem_start_time for t in self._telem_data['time']]
        x_max = xs[-1] if xs else 1

        for key, line in self._lines.items():
            ys = self._telem_data[key]
            line.set_data(xs, ys)
            ax = self._axes[key]
            ax.relim()
            ax.autoscale_view()
            ax.set_xlim(0, max(x_max * 1.05, 10))  # grow right edge with data

        try:
            self._telem_canvas.draw()
        except Exception:
            pass

    # ─── Commands ─────────────────────────────────────────────────────────────

    # All commands: (cmd_id, label, description, min_role, is_critical)
    ALL_COMMANDS = [
        ("PING",               "Ping",               "Check satellite is alive",          UserRole.VIEWER,   False),
        ("REQUEST_TELEMETRY",  "Request Telemetry",  "Force an immediate telemetry report",UserRole.OPERATOR, False),
        ("WAKE_UP",            "Wake Up",            "Wake satellite from sleep mode",     UserRole.OPERATOR, False),
        ("SET_SLEEP_MODE",     "Set Sleep Mode",     "Put satellite into low-power sleep", UserRole.OPERATOR, False),
        ("REBOOT",             "Reboot",             "Restart satellite software",         UserRole.OPERATOR, True),
        ("PRECISION_POINTING", "Point & Capture",   "Aim camera at coordinates & capture",UserRole.OPERATOR, False),
        ("EMERGENCY_SHUTDOWN", "Emergency Shutdown", "Hard-power-off satellite immediately",UserRole.ADMIN,   True),
        ("UPDATE_FIRMWARE",    "Update Firmware",    "Upload and flash new firmware OTA",  UserRole.ADMIN,    True),
    ]

    ROLE_COLORS = {
        UserRole.VIEWER:   '#58a6ff',   # blue
        UserRole.OPERATOR: '#d29922',   # amber
        UserRole.ADMIN:    '#f85149',   # red
    }
    ROLE_LABELS = {
        UserRole.VIEWER:   'VIEWER',
        UserRole.OPERATOR: 'OPERATOR',
        UserRole.ADMIN:    'ADMIN',
    }

    def _build_commands_tab(self):
        frame = tk.Frame(self.notebook, bg=COLORS['bg'])
        self.notebook.add(frame, text="  Commands  ")

        role = self.current_user.role

        # ── Left panel ────────────────────────────────────────────────────────
        left = tk.Frame(frame, bg=COLORS['bg'], width=520)
        left.pack(side='left', fill='both', padx=10, pady=10)
        left.pack_propagate(False)

        # Header
        hdr = tk.Frame(left, bg=COLORS['bg'])
        hdr.pack(fill='x', pady=(0, 6))
        tk.Label(hdr, text="Satellite Command Center",
                 font=FONT_TITLE, fg=COLORS['text'], bg=COLORS['bg']).pack(side='left')
        tk.Label(hdr, text=f"  {self.ROLE_LABELS[role]}  ",
                 font=('Segoe UI', 9, 'bold'), fg='#0f1117',
                 bg=self.ROLE_COLORS[role]).pack(side='left', padx=8)

        # ── Command Reference List ────────────────────────────────────────────
        ref_outer = tk.Frame(left, bg=COLORS['accent2'], padx=1, pady=1)
        ref_outer.pack(fill='x', pady=(0, 6))
        ref_card = tk.Frame(ref_outer, bg=COLORS['surface'], padx=8, pady=6)
        ref_card.pack(fill='both', expand=True)

        tk.Label(ref_card, text="Command Reference  —  click a row to load into console",
                 font=('Segoe UI', 9, 'bold'), fg=COLORS['text_dim'],
                 bg=COLORS['surface']).pack(anchor='w', pady=(0, 4))

        # Treeview for command list
        cols = ('badge', 'command', 'description', 'access')
        self._cmd_tree = ttk.Treeview(ref_card, columns=cols, show='headings',
                                       height=8, selectmode='browse')
        style = ttk.Style()
        style.configure('Cmd.Treeview',
                        background=COLORS['bg'], fieldbackground=COLORS['bg'],
                        foreground=COLORS['text'], font=FONT_MONO, rowheight=22)
        style.configure('Cmd.Treeview.Heading',
                        background=COLORS['primary'], foreground=COLORS['text_dim'],
                        font=('Segoe UI', 8, 'bold'))
        style.map('Cmd.Treeview', background=[('selected', COLORS['primary'])],
                  foreground=[('selected', COLORS['accent'])])
        self._cmd_tree.configure(style='Cmd.Treeview')

        self._cmd_tree.heading('badge',       text='Role')
        self._cmd_tree.heading('command',     text='Command')
        self._cmd_tree.heading('description', text='Description')
        self._cmd_tree.heading('access',      text='You')
        self._cmd_tree.column('badge',       width=72,  anchor='center', stretch=False)
        self._cmd_tree.column('command',     width=160, anchor='w',      stretch=False)
        self._cmd_tree.column('description', width=220, anchor='w')
        self._cmd_tree.column('access',      width=40,  anchor='center', stretch=False)

        for cmd, label, desc, min_role, is_critical in self.ALL_COMMANDS:
            can = role >= min_role
            badge = self.ROLE_LABELS[min_role]
            prefix = "⚠ " if is_critical else ""
            tag = 'critical' if is_critical else ('enabled' if can else 'locked')
            self._cmd_tree.insert('', 'end', iid=cmd,
                                  values=(badge, f"{prefix}{label}", desc,
                                          '✓' if can else '🔒'),
                                  tags=(tag,))

        self._cmd_tree.tag_configure('critical', foreground=COLORS['danger'])
        self._cmd_tree.tag_configure('enabled',  foreground=COLORS['text'])
        self._cmd_tree.tag_configure('locked',   foreground='#484f58')

        vsb = ttk.Scrollbar(ref_card, orient='vertical', command=self._cmd_tree.yview)
        self._cmd_tree.configure(yscrollcommand=vsb.set)
        vsb.pack(side='right', fill='y')
        self._cmd_tree.pack(fill='x')
        self._cmd_tree.bind('<<TreeviewSelect>>', self._on_cmd_selected)

        # ── Command Console ───────────────────────────────────────────────────
        con_outer = tk.Frame(left, bg=COLORS['accent2'], padx=1, pady=1)
        con_outer.pack(fill='x', pady=(0, 6))
        self._console_card = tk.Frame(con_outer, bg=COLORS['surface'], padx=10, pady=8)
        self._console_card.pack(fill='both', expand=True)

        # Selected command display
        sel_row = tk.Frame(self._console_card, bg=COLORS['surface'])
        sel_row.pack(fill='x', pady=(0, 6))
        tk.Label(sel_row, text="Selected:", font=('Segoe UI', 9),
                 fg=COLORS['text_dim'], bg=COLORS['surface']).pack(side='left')
        self._selected_cmd_var = tk.StringVar(value="— none —")
        tk.Label(sel_row, textvariable=self._selected_cmd_var,
                 font=('Segoe UI', 10, 'bold'), fg=COLORS['accent'],
                 bg=COLORS['surface']).pack(side='left', padx=8)

        # Dynamic param area (rebuilt when selection changes)
        self._param_frame = tk.Frame(self._console_card, bg=COLORS['surface'])
        self._param_frame.pack(fill='x', pady=(0, 6))
        self._lat_var = tk.StringVar(value="32.0853")
        self._lon_var = tk.StringVar(value="34.7818")
        self._selected_cmd_id = tk.StringVar(value="")

        # Raw params JSON (always visible, optional override)
        tk.Label(self._console_card, text="Extra params (JSON, optional):",
                 font=('Segoe UI', 8), fg=COLORS['text_dim'],
                 bg=COLORS['surface']).pack(anchor='w')
        self._extra_params_var = tk.StringVar(value="{}")
        tk.Entry(self._console_card, textvariable=self._extra_params_var,
                 font=FONT_MONO, bg=COLORS['primary'], fg=COLORS['text'],
                 insertbackground='white', relief='flat'
                 ).pack(fill='x', ipady=4, pady=(2, 6))

        # Send button
        self._send_btn = tk.Button(
            self._console_card, text="▶  Send Command",
            font=('Segoe UI', 11, 'bold'),
            bg=COLORS['accent'], fg='#0f1117',
            relief='flat', cursor='hand2',
            state='disabled',
            command=self._console_send)
        self._send_btn.pack(fill='x', ipady=8)

        # ── Right panel ───────────────────────────────────────────────────────
        right = tk.Frame(frame, bg=COLORS['bg'])
        right.pack(side='right', fill='both', expand=True, padx=10, pady=10)

        self._build_permission_matrix(right)

        # ── Command status bar ────────────────────────────────────────────────
        status_card = self._make_card(right, "Last Command Status")
        status_card.pack(fill='x', pady=(0, 6))
        self._cmd_status_var   = tk.StringVar(value="No command sent yet")
        self._cmd_status_label = tk.Label(status_card, textvariable=self._cmd_status_var,
                                          font=('Segoe UI', 10, 'bold'),
                                          fg=COLORS['text_dim'], bg=COLORS['surface'],
                                          wraplength=340, justify='left')
        self._cmd_status_label.pack(anchor='w')

        # ── ACK / response log ────────────────────────────────────────────────
        ack_card = self._make_card(right, "Satellite Responses (ACK log)")
        ack_card.pack(fill='both', expand=True, pady=(0, 6))

        self._ack_log = tk.Text(ack_card, bg=COLORS['bg'], fg=COLORS['text'],
                                font=FONT_MONO, height=7, relief='flat',
                                state='disabled', wrap='word')
        sb = ttk.Scrollbar(ack_card, orient='vertical', command=self._ack_log.yview)
        self._ack_log.configure(yscrollcommand=sb.set)
        sb.pack(side='right', fill='y')
        self._ack_log.pack(fill='both', expand=True)
        self._ack_log.tag_config('ok',    foreground=COLORS['success'])
        self._ack_log.tag_config('error', foreground=COLORS['danger'])
        self._ack_log.tag_config('image', foreground=COLORS['accent'])

        # ── Image viewer ──────────────────────────────────────────────────────
        img_outer = tk.Frame(right, bg=COLORS['accent2'], padx=1, pady=1)
        img_outer.pack(fill='x')
        img_card  = tk.Frame(img_outer, bg=COLORS['surface'], padx=8, pady=6)
        img_card.pack(fill='both', expand=True)

        self._img_header = tk.Label(img_card, text="📷 Image Receiver  —  waiting for PRECISION_POINTING",
                                    font=('Segoe UI', 9, 'bold'),
                                    fg=COLORS['text_dim'], bg=COLORS['surface'])
        self._img_header.pack(anchor='w', pady=(0, 4))

        self._img_label = tk.Label(img_card,
                                   text="Send a Point & Capture command\nto receive an image from SAT-001",
                                   font=FONT_MONO, fg=COLORS['text_dim'],
                                   bg=COLORS['surface'], width=42, height=8,
                                   relief='flat', justify='center')
        self._img_label.pack(fill='x')

    def _on_cmd_selected(self, event=None):
        """Called when user clicks a row in the command reference list."""
        sel = self._cmd_tree.selection()
        if not sel:
            return
        cmd = sel[0]   # iid == command id string

        # Find the entry
        entry = next((e for e in self.ALL_COMMANDS if e[0] == cmd), None)
        if not entry:
            return
        cmd_id, label, desc, min_role, is_critical = entry

        self._selected_cmd_id.set(cmd_id)
        self._selected_cmd_var.set(f"{label}  [{cmd_id}]")

        # Rebuild dynamic param area
        for w in self._param_frame.winfo_children():
            w.destroy()

        role = self.current_user.role
        enabled = role >= min_role

        if cmd_id == 'PRECISION_POINTING':
            tk.Label(self._param_frame, text="Coordinates:", font=('Segoe UI', 9),
                     fg=COLORS['text_dim'], bg=COLORS['surface']).pack(anchor='w')
            row = tk.Frame(self._param_frame, bg=COLORS['surface'])
            row.pack(fill='x', pady=2)
            tk.Label(row, text="Lat:", font=FONT_MAIN,
                     fg=COLORS['text'], bg=COLORS['surface']).pack(side='left')
            tk.Entry(row, textvariable=self._lat_var, width=11, font=FONT_MONO,
                     bg=COLORS['primary'], fg=COLORS['text'],
                     insertbackground='white', relief='flat').pack(side='left', padx=4, ipady=3)
            tk.Label(row, text="Lon:", font=FONT_MAIN,
                     fg=COLORS['text'], bg=COLORS['surface']).pack(side='left')
            tk.Entry(row, textvariable=self._lon_var, width=11, font=FONT_MONO,
                     bg=COLORS['primary'], fg=COLORS['text'],
                     insertbackground='white', relief='flat').pack(side='left', padx=4, ipady=3)
        elif cmd_id == 'UPDATE_FIRMWARE':
            tk.Label(self._param_frame,
                     text="Use the Send button → opens a file picker.",
                     font=('Segoe UI', 8), fg=COLORS['text_dim'],
                     bg=COLORS['surface']).pack(anchor='w')
        else:
            tk.Label(self._param_frame,
                     text=f"No extra parameters required for {label}.",
                     font=('Segoe UI', 8), fg=COLORS['text_dim'],
                     bg=COLORS['surface']).pack(anchor='w')

        # Style the send button based on access
        if not enabled:
            self._send_btn.config(
                state='disabled', text=f"🔒  Requires {self.ROLE_LABELS[min_role]}",
                bg='#2d333b', fg='#484f58', cursor='arrow')
        elif is_critical:
            self._send_btn.config(
                state='normal', text=f"⚠  Send  {label}",
                bg=COLORS['danger'], fg='white', cursor='hand2')
        else:
            self._send_btn.config(
                state='normal', text=f"▶  Send  {label}",
                bg=COLORS['accent'], fg='#0f1117', cursor='hand2')

    def _console_send(self):
        """Send whichever command is loaded in the console."""
        cmd = self._selected_cmd_id.get()
        if not cmd:
            return

        entry = next((e for e in self.ALL_COMMANDS if e[0] == cmd), None)
        if not entry:
            return
        _, label, _, min_role, is_critical = entry

        if self.current_user.role < min_role:
            messagebox.showerror("Permission Denied",
                                 f"You need {self.ROLE_LABELS[min_role]} role for this command.")
            return

        # Build params
        params = {}
        if cmd == 'PRECISION_POINTING':
            try:
                params = {'lat': float(self._lat_var.get()),
                          'lon': float(self._lon_var.get())}
            except ValueError:
                messagebox.showerror("Invalid Input", "Lat and Lon must be numbers.")
                return
        elif cmd == 'UPDATE_FIRMWARE':
            self._send_firmware_update()
            return

        # Merge extra JSON params
        extra_raw = self._extra_params_var.get().strip()
        if extra_raw and extra_raw != '{}':
            try:
                import json as _json
                params.update(_json.loads(extra_raw))
            except Exception:
                messagebox.showerror("JSON Error", "Extra params field is not valid JSON.")
                return

        # Confirm for critical commands
        if is_critical:
            if not messagebox.askyesno("Confirm Critical Command",
                                       f"Send '{label}' to the satellite?\nThis action may be irreversible.",
                                       icon='warning'):
                return

        self._send_command(cmd, params or None)

    def _build_permission_matrix(self, parent):
        """Render the permission matrix as a compact Treeview."""
        matrix_card = self._make_card(parent, "Permission Matrix  —  what each role can do")
        matrix_card.pack(fill='x', pady=(0, 6))

        role = self.current_user.role

        cols = ('command', 'viewer', 'operator', 'admin')
        tree = ttk.Treeview(matrix_card, columns=cols, show='headings',
                             height=8, selectmode='none')
        style = ttk.Style()
        style.configure('Matrix.Treeview',
                        background=COLORS['bg'], fieldbackground=COLORS['bg'],
                        foreground=COLORS['text'], font=FONT_MONO, rowheight=20)
        style.configure('Matrix.Treeview.Heading',
                        background=COLORS['primary'], foreground=COLORS['text_dim'],
                        font=('Segoe UI', 8, 'bold'))
        tree.configure(style='Matrix.Treeview')

        # Column headers — highlight current role
        hdr_map = {
            'command':  'Command',
            'viewer':   f"{'▶ ' if role==UserRole.VIEWER  else ''}VIEWER",
            'operator': f"{'▶ ' if role==UserRole.OPERATOR else ''}OPERATOR",
            'admin':    f"{'▶ ' if role==UserRole.ADMIN   else ''}ADMIN",
        }
        widths = {'command': 160, 'viewer': 70, 'operator': 85, 'admin': 65}
        for col in cols:
            tree.heading(col, text=hdr_map[col])
            tree.column(col, width=widths[col], anchor='center' if col != 'command' else 'w',
                        stretch=col == 'command')

        for i, (cmd, label, desc, min_role, is_critical) in enumerate(self.ALL_COMMANDS):
            prefix = "⚠ " if is_critical else "  "
            row = (
                f"{prefix}{label}",
                '✓' if UserRole.VIEWER   >= min_role else '✗',
                '✓' if UserRole.OPERATOR >= min_role else '✗',
                '✓' if UserRole.ADMIN    >= min_role else '✗',
            )
            tag = 'critical' if is_critical else ('even' if i % 2 == 0 else 'odd')
            tree.insert('', 'end', values=row, tags=(tag,))

        tree.tag_configure('critical', foreground=COLORS['danger'])
        tree.tag_configure('even',     background=COLORS['bg'])
        tree.tag_configure('odd',      background='#161b22')
        tree.pack(fill='x')

    def _send_command(self, cmd: str, params: dict = None):
        self.op.send_command(cmd, params, username=self.current_user.username)
        self._append_ack(f"[{time.strftime('%H:%M:%S')}] Sent: {cmd}", 'ok')

    def _send_command_with_confirm(self, cmd: str):
        if messagebox.askyesno("Confirm Critical Command",
                               f"Are you sure you want to send: {cmd}?\nThis may affect the satellite.",
                               icon='warning'):
            self._send_command(cmd)

    def _send_precision_pointing(self):
        try:
            lat = float(self._lat_var.get())
            lon = float(self._lon_var.get())
        except ValueError:
            messagebox.showerror("Invalid Input", "Latitude and longitude must be valid numbers.")
            return
        self._send_command('PRECISION_POINTING', {'lat': lat, 'lon': lon})
        self._append_ack(f"[{time.strftime('%H:%M:%S')}] Sent: PRECISION_POINTING  lat={lat}  lon={lon}", 'ok')

    def _send_custom_command(self):
        cmd = self._custom_cmd_var.get().strip().upper()
        if cmd:
            self._send_command(cmd)
            self._custom_cmd_var.set('')

    def _send_firmware_update(self):
        if self.current_user.role < UserRole.ADMIN:
            messagebox.showerror("Permission Denied", "Admin role required for firmware updates.")
            return
        filepath = filedialog.askopenfilename(
            title="Select Firmware File",
            filetypes=[("Binary files", "*.bin"), ("All files", "*.*")]
        )
        if filepath:
            version = simpledialog.askstring("Version", "Enter firmware version (e.g. 1.2.3):")
            if version:
                try:
                    with open(filepath, 'rb') as f:
                        firmware_data = f.read()
                    if messagebox.askyesno("Confirm Firmware Update",
                                           f"Upload firmware {version}?\nSize: {len(firmware_data)} bytes"):
                        self.op.send_firmware_update(firmware_data, version, self.current_user.username)
                        self._append_ack(f"[{time.strftime('%H:%M:%S')}] Firmware {version} sent.", 'ok')
                except Exception as e:
                    messagebox.showerror("Error", str(e))

    def _append_ack(self, text: str, tag: str = 'ok'):
        self._ack_log.config(state='normal')
        self._ack_log.insert('end', text + '\n', tag)
        self._ack_log.see('end')
        self._ack_log.config(state='disabled')

    # ─── Event Log Tab ────────────────────────────────────────────────────────

    def _build_log_tab(self):
        frame = tk.Frame(self.notebook, bg=COLORS['bg'])
        self.notebook.add(frame, text="  Event Log  ")

        toolbar = tk.Frame(frame, bg=COLORS['bg'])
        toolbar.pack(fill='x', padx=10, pady=5)

        tk.Button(toolbar, text="Refresh", font=FONT_MAIN,
                  bg=COLORS['primary'], fg='white', relief='flat',
                  command=self._refresh_log).pack(side='left', padx=3, ipady=3)

        self._log_filter_var = tk.StringVar(value='All')
        filter_menu = ttk.Combobox(toolbar, textvariable=self._log_filter_var,
                                   values=['All', 'command', 'login', 'anomaly',
                                           'key_exchange', 'distress', 'error'],
                                   width=15, state='readonly')
        filter_menu.pack(side='left', padx=5)
        filter_menu.bind('<<ComboboxSelected>>', lambda e: self._refresh_log())

        cols = ('Time', 'Type', 'User', 'Satellite', 'Details', 'Severity')
        self._log_tree = ttk.Treeview(frame, columns=cols, show='headings', height=25)
        for col, w in zip(cols, [120, 120, 100, 80, 400, 80]):
            self._log_tree.heading(col, text=col)
            self._log_tree.column(col, width=w, anchor='w')

        style = ttk.Style()
        style.configure('Treeview', background=COLORS['surface'],
                        fieldbackground=COLORS['surface'],
                        foreground=COLORS['text'], font=FONT_MONO)
        style.configure('Treeview.Heading', background=COLORS['primary'],
                        foreground=COLORS['text'])

        vsb = ttk.Scrollbar(frame, orient='vertical', command=self._log_tree.yview)
        self._log_tree.configure(yscrollcommand=vsb.set)
        vsb.pack(side='right', fill='y')
        self._log_tree.pack(fill='both', expand=True, padx=10, pady=5)

        self._refresh_log()

    def _refresh_log(self):
        f = self._log_filter_var.get() if hasattr(self, '_log_filter_var') else 'All'
        event_type = None if f == 'All' else f
        rows = self.db.get_event_log(limit=300, event_type=event_type)

        for item in self._log_tree.get_children():
            self._log_tree.delete(item)

        for r in rows:
            t = time.strftime('%d/%m %H:%M:%S', time.localtime(r['timestamp']))
            values = (t, r['event_type'], r['username'] or '-',
                      r['satellite_id'] or '-', r['details'], r['severity'])
            self._log_tree.insert('', 'end', values=values, tags=(r['severity'],))

        self._log_tree.tag_configure('critical', foreground=COLORS['danger'])
        self._log_tree.tag_configure('warning',  foreground=COLORS['warning'])
        self._log_tree.tag_configure('info',     foreground=COLORS['text'])

    # ─── Anomalies Tab ────────────────────────────────────────────────────────

    def _build_anomalies_tab(self):
        frame = tk.Frame(self.notebook, bg=COLORS['bg'])
        self.notebook.add(frame, text="  Anomalies  ")

        tk.Button(frame, text="Refresh Anomalies", font=FONT_MAIN,
                  bg=COLORS['primary'], fg='white', relief='flat',
                  command=self._refresh_anomalies).pack(anchor='w', padx=10, pady=5, ipady=3)

        cols = ('Time', 'Type', 'Severity', 'Description', 'Source')
        self._anom_tree = ttk.Treeview(frame, columns=cols, show='headings', height=25)
        for col, w in zip(cols, [130, 150, 80, 450, 100]):
            self._anom_tree.heading(col, text=col)
            self._anom_tree.column(col, width=w, anchor='w')

        vsb = ttk.Scrollbar(frame, orient='vertical', command=self._anom_tree.yview)
        self._anom_tree.configure(yscrollcommand=vsb.set)
        vsb.pack(side='right', fill='y')
        self._anom_tree.pack(fill='both', expand=True, padx=10, pady=5)
        self._refresh_anomalies()

    def _refresh_anomalies(self):
        rows = self.db.get_anomalies(limit=100)
        for item in self._anom_tree.get_children():
            self._anom_tree.delete(item)
        for r in rows:
            t   = time.strftime('%d/%m %H:%M:%S', time.localtime(r['timestamp']))
            src = 'AI' if 'ai' in r['anomaly_type'] else 'Rule'
            values = (t, r['anomaly_type'], r['severity'], r['description'][:80], src)
            self._anom_tree.insert('', 'end', values=values, tags=(r['severity'],))
        self._anom_tree.tag_configure('critical', foreground=COLORS['danger'])
        self._anom_tree.tag_configure('warning',  foreground=COLORS['warning'])
        self._anom_tree.tag_configure('info',     foreground=COLORS['info'])

    # ─── Admin Tab ────────────────────────────────────────────────────────────

    def _build_admin_tab(self):
        frame = tk.Frame(self.notebook, bg=COLORS['bg'])
        self.notebook.add(frame, text="  User Management  ")

        left = tk.Frame(frame, bg=COLORS['bg'], width=400)
        left.pack(side='left', fill='y', padx=15, pady=10)
        left.pack_propagate(False)

        tk.Label(left, text="User Management", font=FONT_TITLE,
                 fg=COLORS['text'], bg=COLORS['bg']).pack(anchor='w', pady=5)

        new_card = self._make_card(left, "Create New User")
        new_card.pack(fill='x', pady=5)

        tk.Label(new_card, text="Username:", font=FONT_MAIN,
                 fg=COLORS['text'], bg=COLORS['surface']).pack(anchor='w')
        self._new_user_var = tk.StringVar()
        tk.Entry(new_card, textvariable=self._new_user_var,
                 bg=COLORS['primary'], fg=COLORS['text'], insertbackground='white',
                 relief='flat', font=FONT_MAIN).pack(fill='x', pady=2, ipady=4)

        tk.Label(new_card, text="Password:", font=FONT_MAIN,
                 fg=COLORS['text'], bg=COLORS['surface']).pack(anchor='w')
        self._new_pass_var = tk.StringVar()
        tk.Entry(new_card, textvariable=self._new_pass_var, show='*',
                 bg=COLORS['primary'], fg=COLORS['text'], insertbackground='white',
                 relief='flat', font=FONT_MAIN).pack(fill='x', pady=2, ipady=4)

        tk.Label(new_card, text="Role:", font=FONT_MAIN,
                 fg=COLORS['text'], bg=COLORS['surface']).pack(anchor='w')
        self._new_role_var = tk.StringVar(value='viewer')
        role_cb = ttk.Combobox(new_card, textvariable=self._new_role_var,
                               values=['viewer', 'operator', 'admin'],
                               state='readonly', width=18)
        role_cb.pack(pady=2)

        tk.Button(new_card, text="Create User", font=FONT_MAIN,
                  bg=COLORS['success'], fg='white', relief='flat',
                  command=self._create_user).pack(fill='x', pady=5, ipady=5)

        right = tk.Frame(frame, bg=COLORS['bg'])
        right.pack(side='right', fill='both', expand=True, padx=10, pady=10)

        users_card = self._make_card(right, "System Users")
        users_card.pack(fill='both', expand=True)

        cols = ('ID', 'Username', 'Role', 'Last Login', 'Active')
        self._users_tree = ttk.Treeview(users_card, columns=cols, show='headings', height=15)
        for col, w in zip(cols, [40, 150, 100, 160, 60]):
            self._users_tree.heading(col, text=col)
            self._users_tree.column(col, width=w, anchor='center')

        vsb = ttk.Scrollbar(users_card, orient='vertical', command=self._users_tree.yview)
        self._users_tree.configure(yscrollcommand=vsb.set)
        vsb.pack(side='right', fill='y')
        self._users_tree.pack(fill='both', expand=True)

        btns = tk.Frame(users_card, bg=COLORS['surface'])
        btns.pack(fill='x', pady=5)
        tk.Button(btns, text="Refresh", font=FONT_MAIN, bg=COLORS['primary'],
                  fg='white', relief='flat', command=self._refresh_users).pack(side='left', padx=3, ipady=3)
        tk.Button(btns, text="Deactivate User", font=FONT_MAIN, bg=COLORS['danger'],
                  fg='white', relief='flat', command=self._deactivate_user).pack(side='left', padx=3, ipady=3)
        tk.Button(btns, text="Change Role", font=FONT_MAIN, bg=COLORS['warning'],
                  fg='#0f1117', relief='flat', command=self._change_role).pack(side='left', padx=3, ipady=3)

        self._refresh_users()

    def _create_user(self):
        username = self._new_user_var.get().strip()
        password = self._new_pass_var.get()
        role_map = {'viewer': UserRole.VIEWER, 'operator': UserRole.OPERATOR, 'admin': UserRole.ADMIN}
        role = role_map.get(self._new_role_var.get(), UserRole.VIEWER)

        if not username or not password:
            messagebox.showerror("Error", "Please fill in username and password.")
            return
        if self.db.create_user(username, password, role):
            messagebox.showinfo("Success", f"User '{username}' created.")
            self._new_user_var.set('')
            self._new_pass_var.set('')
            self._refresh_users()
        else:
            messagebox.showerror("Error", f"Username '{username}' already exists.")

    def _refresh_users(self):
        for item in self._users_tree.get_children():
            self._users_tree.delete(item)
        for u in self.db.get_all_users():
            last = time.strftime('%d/%m/%Y %H:%M', time.localtime(u.last_login)) if u.last_login else '-'
            self._users_tree.insert('', 'end', values=(
                u.id, u.username, u.role.label, last, 'Yes' if u.is_active else 'No'
            ))

    def _deactivate_user(self):
        sel = self._users_tree.selection()
        if not sel:
            return
        item = self._users_tree.item(sel[0])
        username = item['values'][1]
        if username == self.current_user.username:
            messagebox.showerror("Error", "You cannot deactivate your own account.")
            return
        if messagebox.askyesno("Confirm", f"Deactivate user '{username}'?"):
            self.db.deactivate_user(username, self.current_user.username)
            self._refresh_users()

    def _change_role(self):
        sel = self._users_tree.selection()
        if not sel:
            return
        item = self._users_tree.item(sel[0])
        username = item['values'][1]
        new_role_name = simpledialog.askstring(
            "Change Role", f"New role for {username}:\n(viewer / operator / admin)")
        role_map = {'viewer': UserRole.VIEWER, 'operator': UserRole.OPERATOR, 'admin': UserRole.ADMIN}
        if new_role_name and new_role_name.lower() in role_map:
            self.db.update_user_role(username, role_map[new_role_name.lower()],
                                     self.current_user.username)
            self._refresh_users()

    # ─── Periodic Update & Events ─────────────────────────────────────────────

    def _periodic_update(self):
        try:
            while not self._event_queue.empty():
                if not self.current_user:
                    break  # leave events queued until login — don't discard them
                try:
                    event, data = self._event_queue.get_nowait()
                    self._handle_ui_event(event, data)
                except queue.Empty:
                    break
                except Exception as e:
                    logger.warning(f"UI event error: {e}")

            if self.current_user:
                self._update_dashboard()
        except Exception as e:
            logger.error(f"Periodic update error: {e}")
        finally:
            self.root.after(1000, self._periodic_update)

    def _on_op_event(self, event: str, data: dict):
        """Receives ALL events from OperatorClient (both gs-side and sat_ prefixed)."""
        self._event_queue.put((event, data))

    def _handle_ui_event(self, event: str, data: dict):
        ts = time.strftime('%H:%M:%S')

        if event == 'telemetry':
            self._update_telemetry_graphs(data)
            self._refresh_anomaly_indicators(data)
            # Show a brief telemetry summary in the dashboard every 6th packet (~30 s)
            self._telem_count = getattr(self, '_telem_count', 0) + 1
            if self._telem_count % 6 == 1:
                b = data.get('battery_percent', 0)
                t = data.get('temperature', 0)
                a = data.get('altitude_km', 0)
                s = data.get('signal_strength_dbm', 0)
                self._log_to_dash(
                    f"📊 Telemetry #{self._telem_count}: "
                    f"batt={b:.1f}%  temp={t:.1f}°C  alt={a:.1f}km  sig={s:.1f}dBm",
                    'info')

        elif event == 'command_failed':
            cmd    = data.get('command', '?')
            reason = data.get('reason', 'unknown')
            msg    = f"[{ts}] ✗ {cmd} — FAILED: {reason}"
            self._append_ack(msg, 'error')
            self._log_to_dash(msg, 'warning')
            if hasattr(self, '_cmd_status_var'):
                self._cmd_status_var.set(f"⚠ {cmd} failed — satellite out of range?")
                self._cmd_status_label.config(fg=COLORS['danger'])

        elif event == 'command_ack':
            cmd    = data.get('command', '?')
            status = data.get('status', '?')
            ok     = status in ('ok', 'pointing_and_capturing', 'rebooting', 'shutdown')
            color  = 'ok' if ok else 'error'
            icon   = '✓' if ok else '✗'
            msg    = f"[{ts}] {icon} ACK: {cmd} → {status}"
            self._append_ack(msg, color)
            self._log_to_dash(msg, 'success' if ok else 'critical')
            # Extra hint for specific commands
            if ok and cmd == 'REQUEST_TELEMETRY':
                self._append_ack(
                    f"         ↳ Telemetry data received — see the Telemetry Graphs tab", 'ok')
            elif ok and cmd == 'PING':
                self._append_ack(f"         ↳ Satellite is alive and responding", 'ok')
            elif status == 'rebooting':
                self._append_ack(f"         ↳ Satellite is rebooting (errors cleared)", 'ok')
            elif status == 'pointing_and_capturing':
                self._append_ack(f"         ↳ Pointing camera… image chunks incoming", 'ok')
            # Update the status bar in commands tab
            if hasattr(self, '_cmd_status_var'):
                self._cmd_status_var.set(f"Last response: {cmd} → {status}")
                self._cmd_status_label.config(fg=COLORS['success'] if ok else COLORS['danger'])

        elif event == 'image_received':
            sat       = data.get('satellite', '?')
            img_bytes = data.get('image_bytes', b'')
            size      = len(img_bytes)
            self._append_ack(f"[{ts}] 📷 Image received from {sat} ({size:,} bytes)", 'image')
            self._log_to_dash(f"📷 Image received from {sat} ({size:,} bytes)", 'info')
            self._show_image(sat, img_bytes)
            # Switch to the Commands tab so the image is immediately visible
            try:
                self.notebook.select(2)   # Commands tab is index 2
            except Exception:
                pass

        elif event == 'key_exchanged':
            self._log_to_dash(f"🔒 ECDH key exchange complete — AES-256-GCM active (key {data.get('key_id','?')[:8]}…)", 'success')

        elif event == 'heartbeat':
            pass  # silent — dashboard updates via _update_dashboard every second

        elif event == 'distress':
            self._log_to_dash(f"🆘 DISTRESS SIGNAL from SAT-001: {data.get('reason','')}", 'critical')
            messagebox.showwarning("Distress Signal!", f"Satellite sent a distress signal!\n{data}")

        elif event == 'invalid_signature':
            self._log_to_dash("⚠  Invalid signature detected — possible spoofing attack!", 'critical')

        elif event == 'anomaly':
            sev = data.get('severity', 'warning')
            self._log_to_dash(f"⚠  Anomaly [{sev.upper()}]: {data.get('description','')}", sev)

        elif event == 'ai_analysis':
            self._log_to_dash(f"[AI] {data.get('result','')[:120]}", 'info')

        elif event == 'sat_contact_established':
            orbit = data.get('orbit', '?')
            self._log_to_dash(f"📡 SAT-001 entered range — orbit #{orbit}. Link established.", 'success')

        elif event == 'sat_contact_lost':
            self._log_to_dash("📡 SAT-001 left range — entering blackout.", 'warning')

        elif event == 'sat_state_changed':
            state_id = data.get('state', 0)
            try:
                name = SatelliteState(state_id).name
            except Exception:
                name = str(state_id)
            self._log_to_dash(f"🛰  SAT-001 state → {name}", 'info')

    def _post_login_status(self):
        """Write a snapshot of current system state to the dashboard log right after login."""
        gs  = self.op.get_status()
        sat = self.op.get_sat_status()
        self._log_to_dash(
            f"━━━  Logged in as {self.current_user.username}  [{self.current_user.role.label}]  ━━━", 'success')
        link = "CONNECTED" if gs.get('connected') else "waiting for satellite connection…"
        self._log_to_dash(f"Ground station TCP: {link}", 'info')
        state_name = SatelliteState(sat.get('state', 0)).name
        in_range   = sat.get('in_range', False)
        self._log_to_dash(
            f"SAT-001: {state_name}  |  {'IN RANGE' if in_range else 'OUT OF RANGE'}"
            f"  |  orbit #{sat.get('orbit_number', 0)}",
            'success' if in_range else 'info')
        if gs.get('encrypted'):
            self._log_to_dash("AES-256-GCM encryption: ACTIVE ✓", 'success')
        else:
            self._log_to_dash("Encryption: key exchange pending (happens within ~5 s of connection)", 'warning')
        self._log_to_dash("Live events will appear here automatically.", 'info')

    def _show_image(self, sat_id: str, image_bytes: bytes):
        """Display a received satellite image in the Commands tab image panel.

        Rendering priority:
          1. tk.PhotoImage  — built-in PNG support (Tk 8.6+), zero extra deps
          2. Pillow         — if installed, allows better resizing
          3. Text fallback  — should never be reached for a valid PNG
        """
        if not hasattr(self, '_img_label'):
            return

        import base64, io as _io
        ts  = time.strftime('%H:%M:%S')
        hdr = f"📷 Last Image — {ts}  (from {sat_id})  {len(image_bytes):,} bytes"

        # ── Strategy 1: native tk.PhotoImage (supports PNG, no Pillow needed) ─
        try:
            b64  = base64.b64encode(image_bytes).decode('ascii')
            photo = tk.PhotoImage(data=b64)

            # Scale down if larger than the panel (tk.PhotoImage supports subsample)
            max_w, max_h = 380, 260
            sw = max(1, photo.width()  // max_w + (1 if photo.width()  % max_w else 0))
            sh = max(1, photo.height() // max_h + (1 if photo.height() % max_h else 0))
            scale = max(sw, sh)
            if scale > 1:
                photo = photo.subsample(scale, scale)

            self._img_label.config(image=photo, text='', compound='none')
            self._img_label._photo = photo      # keep reference — prevents GC
            self._img_header.config(text=hdr, fg=COLORS['accent'])
            logger.info(f"Image displayed via tk.PhotoImage ({photo.width()}×{photo.height()})")
            return
        except Exception as e:
            logger.debug(f"tk.PhotoImage display failed: {e}")

        # ── Strategy 2: Pillow (better quality resize) ────────────────────────
        try:
            from PIL import Image, ImageTk
            img   = Image.open(_io.BytesIO(image_bytes))
            img.thumbnail((380, 260), Image.LANCZOS)
            photo = ImageTk.PhotoImage(img)
            self._img_label.config(image=photo, text='', compound='none')
            self._img_label._photo = photo
            self._img_header.config(text=hdr, fg=COLORS['accent'])
            logger.info(f"Image displayed via Pillow ({img.width}×{img.height})")
            return
        except ImportError:
            pass
        except Exception as e:
            logger.warning(f"Pillow display failed: {e}")

        # ── Strategy 3: text fallback (should never reach here for valid PNG) ─
        self._img_label.config(
            image='', compound='none',
            text=f"⚠  Could not render image\n({len(image_bytes):,} bytes received)",
            fg=COLORS['warning'])
        self._img_header.config(text=hdr, fg=COLORS['warning'])

    def _update_dashboard(self):
        gs_status  = self.op.get_status()
        sat_status = self.op.get_sat_status()

        # Status bar
        in_range = sat_status.get('in_range', False)
        self._sat_contact_label.config(
            text="●  IN RANGE" if in_range else "○  OUT OF RANGE",
            fg=COLORS['sat_in'] if in_range else COLORS['sat_out'])
        state_name = SatelliteState(sat_status.get('state', 0)).name
        self._sat_state_label.config(text=state_name)
        self._orbit_var.set(f"Orbit #{sat_status.get('orbit_number', 0)}")

        enc = gs_status.get('encrypted', False)
        self._enc_var.set("🔒  AES-256-GCM active" if enc else "⚠  Awaiting encryption")
        self._enc_label.config(fg=COLORS['success'] if enc else COLORS['warning'])

        # Metric tiles
        telem = gs_status.get('last_telemetry') or {}

        def _fmt(val, decimals=1):
            try:
                return f"{float(val):.{decimals}f}"
            except (TypeError, ValueError):
                return "--"

        if telem:
            self._metric_vars['battery_percent'].set(_fmt(telem.get('battery_percent')))
            self._metric_vars['temperature'].set(_fmt(telem.get('temperature')))
            self._metric_vars['altitude_km'].set(_fmt(telem.get('altitude_km')))
            self._metric_vars['solar_current_ma'].set(_fmt(telem.get('solar_current_ma')))
            self._metric_vars['cpu_temp'].set(_fmt(telem.get('cpu_temp')))
            self._metric_vars['signal_strength_dbm'].set(_fmt(telem.get('signal_strength_dbm')))

    def _quick_cmd(self, cmd: str):
        """Send a command from the dashboard quick-actions panel."""
        from database import UserRole as _UR
        min_roles = {'PING': _UR.VIEWER, 'REQUEST_TELEMETRY': _UR.OPERATOR,
                     'WAKE_UP': _UR.OPERATOR}
        required = min_roles.get(cmd, _UR.OPERATOR)
        if self.current_user.role < required:
            messagebox.showerror("Permission Denied",
                                 f"You need {self.ROLE_LABELS[required]} role for '{cmd}'.")
            return
        self._send_command(cmd)
        self._log_to_dash(f"→ Sent: {cmd}", 'info')

    def _dash_precision_pointing(self):
        """Send PRECISION_POINTING from the dashboard panel."""
        if self.current_user.role < UserRole.OPERATOR:
            messagebox.showerror("Permission Denied",
                                 "Operator or Admin role required for Point & Capture.")
            return
        try:
            lat = float(self._dash_lat_var.get())
            lon = float(self._dash_lon_var.get())
        except ValueError:
            messagebox.showerror("Invalid Input",
                                 "Latitude and Longitude must be numbers.\n"
                                 "e.g.  Lat: 32.0853   Lon: 34.7818")
            return
        self._send_command('PRECISION_POINTING', {'lat': lat, 'lon': lon})
        self._log_to_dash(
            f"📡 PRECISION_POINTING → lat={lat:.4f}, lon={lon:.4f}  (image incoming…)", 'info')

    def _refresh_anomaly_indicators(self, telem: dict):
        batt = telem.get('battery_percent', 100)
        temp = telem.get('temperature', 20)
        if batt < 20:
            self._log_to_dash(f"⚠  Low battery: {batt:.1f}%", 'critical')
        if temp > 65:
            self._log_to_dash(f"⚠  High temperature: {temp:.1f}°C", 'warning')

    def _log_to_dash(self, text: str, tag: str = 'info'):
        if not hasattr(self, '_dash_log'):
            return
        t = time.strftime('%H:%M:%S')
        tag_map = {'critical': 'critical', 'danger': 'critical',
                   'warning': 'warning', 'success': 'success', 'info': 'info'}
        self._dash_log.config(state='normal')
        self._dash_log.insert('end', f"[{t}]  {text}\n", tag_map.get(tag, 'info'))
        self._dash_log.see('end')
        self._dash_log.config(state='disabled')

    def _logout(self):
        self.db.log_event('logout', username=self.current_user.username,
                          details='User signed out')
        self.current_user = None
        for widget in self.root.winfo_children():
            widget.destroy()
        self._build_login()
