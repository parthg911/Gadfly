import customtkinter as ctk
import threading
import subprocess
import sys
from tkinter import filedialog, messagebox
import json
import os
import tkinter as tk
import datetime
from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, HRFlowable, Table, TableStyle
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import inch

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("dark-blue")

app = ctk.CTk()
app.title("Gadfly - Web Security Scanner")
app.geometry("1500x900")
app.resizable(True, True)
app.minsize(800, 800)
app.configure(fg_color="#2a2a2a")
app.withdraw()  # Hide until splash done

critical_count = [0]
high_count = [0]
medium_count = [0]
is_scanning = [False]

# ─── OUTPUT HELPERS ─────────────────────────────────────
def tb_insert(msg, tag="normal"):
    output_box.configure(state="normal")
    output_box.insert("end", msg, tag)
    output_box.configure(state="disabled")
    output_box.see("end")

def tb_clear():
    output_box.configure(state="normal")
    output_box.delete("0.0", "end")
    output_box.configure(state="disabled")

def details_insert(msg, tag="normal"):
    details_box.configure(state="normal")
    details_box.insert("end", msg, tag)
    details_box.configure(state="disabled")

def details_clear():
    details_box.configure(state="normal")
    details_box.delete("0.0", "end")
    details_box.configure(state="disabled")

# ─── CANVAS DRAW ────────────────────────────────────────
def draw_canvas(bg):
    canvas.delete("all")
    canvas.configure(bg=bg)
    # Grunge texture lines
    import random
    rng = random.Random(42)
    for _ in range(60):
        x1 = rng.randint(0, 520)
        y1 = rng.randint(0, 80)
        x2 = x1 + rng.randint(5, 30)
        y2 = y1 + rng.randint(0, 3)
        canvas.create_line(x1, y1, x2, y2, fill="#333333", width=1)
    canvas.create_polygon(30, 5, 95, 5, 95, 50, 62, 72, 30, 50, fill="#5a1a1a", outline="#aa2020", width=2)
    canvas.create_polygon(37, 12, 88, 12, 88, 48, 62, 63, 37, 48, fill=bg, outline="")
    canvas.create_text(62, 38, text="🪰", fill="#aa2020", font=("Courier", 20, "bold"))
    canvas.create_text(112, 24, text="[ Gadfly ]", fill="#aa2020", font=("Courier", 26, "bold"), anchor="w")
    canvas.create_line(112, 45, 400, 45, fill="#aa2020", width=1)
    canvas.create_line(112, 47, 340, 47, fill="#4a1010", width=1)
    canvas.create_text(112, 62, text="█ Black-Box Web Security Scanner", fill="#886655", font=("Courier", 11), anchor="w")

# ─── SPLASH SCREEN ──────────────────────────────────────
def show_splash():
    splash = tk.Toplevel(app)
    splash.title("")
    splash.resizable(False, False)
    splash.overrideredirect(True)
    sw, sh = 480, 300
    screen_w = splash.winfo_screenwidth()
    screen_h = splash.winfo_screenheight()
    x = (screen_w // 2) - (sw // 2)
    y = (screen_h // 2) - (sh // 2)
    splash.geometry(f"{sw}x{sh}+{x}+{y}")
    splash.configure(bg="#0a0a0a")
    splash.lift()
    splash.attributes("-topmost", True)
    splash.update_idletasks()
    app.withdraw()

    border = tk.Frame(splash, bg="#aa2020", bd=1)
    border.place(x=0, y=0, width=sw, height=sh)
    inner = tk.Frame(border, bg="#0a0a0a")
    inner.place(x=1, y=1, width=sw-2, height=sh-2)

    logo_canvas = tk.Canvas(inner, width=80, height=80, bg="#0a0a0a", highlightthickness=0)
    logo_canvas.pack(pady=(25, 5))
    logo_canvas.create_polygon(40, 5, 75, 5, 75, 45, 40, 65, 5, 45, fill="#5a1a1a", outline="#aa2020", width=2)
    logo_canvas.create_polygon(40, 12, 68, 12, 68, 43, 40, 58, 12, 43, fill="#0a0a0a", outline="")
    logo_canvas.create_text(40, 35, text="GF", fill="#aa2020", font=("Courier", 22, "bold"))

    tk.Label(inner, text="[ Gadfly ]", bg="#0a0a0a", fg="#aa2020", font=("Courier", 22, "bold")).pack(pady=(0, 3))
    tk.Label(inner, text="Black-Box Web Security Scanner", bg="#0a0a0a", fg="#664444", font=("Courier", 9)).pack()

    msg_var = tk.StringVar(value="Initializing...")
    tk.Label(inner, textvariable=msg_var, bg="#0a0a0a", fg="#886666", font=("Courier", 9)).pack(pady=(15, 5))

    bar_canvas = tk.Canvas(inner, width=380, height=6, bg="#1a1a1a", highlightthickness=0)
    bar_canvas.pack(pady=5)
    bar_fill = bar_canvas.create_rectangle(0, 0, 0, 6, fill="#aa2020", outline="")

    tk.Label(inner, text="v1.0.0  |  By Parth", bg="#0a0a0a", fg="#333333", font=("Courier", 8)).pack(pady=(8, 0))

    messages = ["Initializing...", "Loading security engine...", "Preparing modules...", "Configuring scanner...", "Almost ready..."]
    steps = 60

    def animate(step=0):
        if step > steps:
            splash.destroy()
            app.deiconify()
            app.lift()
            app.focus_force()
            return
        progress = step / steps
        bar_canvas.coords(bar_fill, 0, 0, int(380 * progress), 6)
        msg_var.set(messages[int(progress * (len(messages) - 1))])
        splash.after(40, lambda: animate(step + 1))

    splash.after(100, lambda: animate(0))

# ─── HEADER ─────────────────────────────────────────────
header_frame = ctk.CTkFrame(app, fg_color="#222222", corner_radius=12)
header_frame.pack(pady=10, padx=20, fill="x")

canvas = tk.Canvas(header_frame, width=520, height=80, bg="#222222", highlightthickness=0)
canvas.pack(side="left", padx=15, pady=8)
draw_canvas("#222222")

# ─── NOTES BOX ──────────────────────────────────────────
notes_outer = ctk.CTkFrame(header_frame, fg_color="#1e1e1e", corner_radius=10)
notes_outer.pack(side="right", padx=20, pady=10, fill="y")

notes_box = tk.Text(notes_outer, width=40, height=4,
    bg="#1e1e1e", fg="#ffffff", insertbackground="#aa2020",
    font=("Courier", 11), relief="flat", bd=0,
    wrap="word", padx=8, pady=6)
notes_box.pack(fill="both", expand=True, padx=2, pady=(6, 24))
notes_box.insert("1.0", "Notes / To-do...")
notes_box.config(fg="#555555")

def on_notes_focus_in(event):
    if notes_box.get("1.0", "end-1c") == "Notes / To-do...":
        notes_box.delete("1.0", "end")
        notes_box.config(fg="#ffffff")

def on_notes_focus_out(event):
    if not notes_box.get("1.0", "end-1c").strip():
        notes_box.insert("1.0", "Notes / To-do...")
        notes_box.config(fg="#555555")

def on_notes_key(event):
    content = notes_box.get("1.0", "end-1c")
    word_count = len(content.split())
    if word_count >= 30 and event.keysym not in (
        "BackSpace", "Delete", "Left", "Right", "Up", "Down", "Home", "End"
    ):
        return "break"

notes_box.bind("<FocusIn>", on_notes_focus_in)
notes_box.bind("<FocusOut>", on_notes_focus_out)
notes_box.bind("<Key>", on_notes_key)

# ── Load saved notes ──
NOTES_FILE = "gadfly_notes.txt"
if os.path.exists(NOTES_FILE):
    saved = open(NOTES_FILE).read()
    if saved.strip():
        notes_box.delete("1.0", "end")
        notes_box.insert("1.0", saved)
        notes_box.config(fg="#ffffff")

def save_notes():
    content = notes_box.get("1.0", "end-1c")
    if content != "Notes / To-do...":
        with open(NOTES_FILE, "w") as f:
            f.write(content)
    app.after(30000, save_notes)

app.after(30000, save_notes)

def clear_notes():
    notes_box.delete("1.0", "end")
    notes_box.insert("1.0", "Notes / To-do...")
    notes_box.config(fg="#555555")
    if os.path.exists(NOTES_FILE):
        os.remove(NOTES_FILE)

notes_clear_btn = tk.Button(notes_outer, text="clear", bg="#1e1e1e", fg="#aa2020",
    activebackground="#1e1e1e", activeforeground="#cc3030",
    relief="flat", font=("Courier", 9), cursor="hand2",
    command=clear_notes)
notes_clear_btn.place(relx=1.0, rely=1.0, anchor="se", x=-6, y=-4)

version_frame = ctk.CTkFrame(header_frame, fg_color="#1e1e1e", corner_radius=8)
version_frame.pack(side="right", padx=30, pady=15)
ctk.CTkLabel(version_frame, text="v1.0.0", font=ctk.CTkFont(size=14, weight="bold"), text_color="#aa2020").pack(padx=14, pady=3)
ctk.CTkLabel(version_frame, text="By Parth", font=ctk.CTkFont(size=12), text_color="#999999").pack(padx=14, pady=3)
ctk.CTkLabel(version_frame, text="Security Tool", font=ctk.CTkFont(size=12), text_color="#aa2020").pack(padx=14, pady=3)

# ─── PAGE CONTAINER ─────────────────────────────────────
page_container = ctk.CTkFrame(app, fg_color="transparent")
page_container.pack(fill="both", expand=True, padx=20, pady=(5, 0))

global_footer = ctk.CTkFrame(app, fg_color="#1e1e1e", corner_radius=0, border_width=1, border_color="#3a1515")
global_footer.pack(fill="x", padx=20, pady=(0, 5))
global_footer.lift()
ctk.CTkLabel(global_footer, text="© 2026 Gadfly by Parth. All rights reserved.",
    font=ctk.CTkFont(size=12), text_color="#555555").pack(side="left", padx=10, pady=5)
ctk.CTkButton(global_footer, text="Terms & Conditions", width=150, height=26,
    fg_color="transparent", hover_color="#2a2020", text_color="#aa2020",
    font=ctk.CTkFont(size=12), command=lambda: show_terms()).pack(side="left", padx=5)
ctk.CTkButton(global_footer, text="Privacy Policy", width=130, height=26,
    fg_color="transparent", hover_color="#2a2020", text_color="#aa2020",
    font=ctk.CTkFont(size=12), command=lambda: show_privacy()).pack(side="left", padx=5)

home_page = ctk.CTkScrollableFrame(page_container, fg_color="transparent",
    scrollbar_button_color="#2a2020", scrollbar_button_hover_color="#aa2020")
scan_page = ctk.CTkFrame(page_container, fg_color="transparent")
terms_page = ctk.CTkScrollableFrame(page_container, fg_color="transparent")
privacy_page = ctk.CTkScrollableFrame(page_container, fg_color="transparent")

def show_home():
    scan_page.pack_forget()
    terms_page.pack_forget()
    privacy_page.pack_forget()
    home_page.pack(fill="both", expand=True)
    refresh_home_stats()

def show_scan():
    home_page.pack_forget()
    terms_page.pack_forget()
    privacy_page.pack_forget()
    scan_page.pack(fill="both", expand=True)
    if output_box.get("1.0", "end").strip() == "":
        tb_insert(welcome_text, "normal")

def show_terms():
    home_page.pack_forget()
    scan_page.pack_forget()
    privacy_page.pack_forget()
    terms_page.pack(fill="both", expand=True)

def show_privacy():
    home_page.pack_forget()
    scan_page.pack_forget()
    terms_page.pack_forget()
    privacy_page.pack(fill="both", expand=True)

welcome_text = """
  Scanner Overview
  ─────────────────────────────────────────────────────
  Designed for developers, QA engineers, and security
  professionals, this tool performs automated checks
  against PHP web applications and highlights potential
  security concerns that may require further investigation.

  Features
  ─────────────────────────────────────────────────────
  ✓  Fast automated analysis
  ✓  PHP-focused security checks
  ✓  Security header review
  ✓  Configuration assessment
  ✓  Actionable findings and recommendations

  Note
  ─────────────────────────────────────────────────────
  Automated scans cannot identify every security issue.
  Results should be used as a starting point for further
  testing and verification.
"""
_resize_job = [None]

app.bind_all("<MouseWheel>", lambda e: home_page._parent_canvas.yview_scroll(int(-1*(e.delta/120))*6, "units"))

# ─── HOME PAGE ──────────────────────────────────────────
welcome_frame = ctk.CTkFrame(home_page, fg_color="#1e1e1e", corner_radius=12)
welcome_frame.pack(fill="x", pady=(1, 1))

welcome_inner = ctk.CTkFrame(welcome_frame, fg_color="transparent")
welcome_inner.pack(fill="x", padx=20, pady=4)

title_block = ctk.CTkFrame(welcome_inner, fg_color="transparent")
title_block.pack(side="left")
ctk.CTkLabel(title_block, text="Welcome to Gadfly",
    font=ctk.CTkFont(size=22, weight="bold"), text_color="#aa2020").pack(anchor="w")
ctk.CTkLabel(title_block,
    text="A powerful black-box security scanner for PHP, Node.js and Python web applications.",
    font=ctk.CTkFont(size=14), text_color="#aaaaaa").pack(anchor="w", pady=(4, 0))

ctk.CTkButton(welcome_inner, text="Start Scanning", width=180, height=46,
    fg_color="#aa2020", hover_color="#9a3030",
    font=ctk.CTkFont(size=14, weight="bold"),
    command=show_scan).pack(side="right", anchor="center")

ctk.CTkLabel(home_page, text="CAPABILITIES",
    font=ctk.CTkFont(size=13, weight="bold"), text_color="#aa2020").pack(pady=(3, 1), anchor="w")

features_frame = ctk.CTkFrame(home_page, fg_color="transparent",
    border_color="#3a2020", border_width=1, corner_radius=12)
features_frame.pack(fill="x", pady=2)

features = [
    ("🔍", "Route Scanner", "Discovers hidden & sensitive routes"),
    ("🔰", "Header Analysis", "Detects missing security headers"),
    ("🔒", "CSRF Detection", "Checks CSRF token protection"),
    ("💉", "SQLi Probe", "Tests for SQL injection vectors"),
    ("⚡", "XSS Probe", "Detects cross-site scripting risks"),
    ("🍪", "Cookie Security", "Checks HttpOnly, Secure, SameSite flags"),
    ("🌐", "Subdomain Scan", "Enumerates subdomains"),
    ("🔑", "Auth Detection", "Finds exposed login panels"),
    ("📁", "File Exposure", "Detects exposed .env, .git, config files"),
    ("🧩", "Multi-Framework", "Laravel • WordPress • Node/Express • Django"),
    ("⚙", "Rate Limiting", "Tests brute force protection"),
    ("🔗", "Host Injection", "Checks host header injection"),
    ("📊", "AI Analysis", "Smart rule-based risk assessment"),
    ("🔎", "IDOR / API Scan", "Detects exposed API endpoints"),
    ("🚧", "Coming Soon", "More features are on the way"),
    ("🚧", "Coming Soon", "More features are on the way"),
]

feature_cards = []
grid_frame = ctk.CTkFrame(features_frame, fg_color="transparent")
grid_frame.pack(fill="x", padx=10, pady=2)

COLS = 4
for i, (icon, title, desc) in enumerate(features):
    r = i // COLS
    c = i % COLS
    card = ctk.CTkFrame(grid_frame, fg_color="#1e1e1e", corner_radius=8, width=220, height=98)
    card.grid(row=r, column=c, padx=5, pady=4, sticky="nsew")
    card.grid_propagate(False)
    feature_cards.append(card)
    inner = ctk.CTkFrame(card, fg_color="transparent")
    inner.place(relx=0.5, rely=0.5, anchor="center", y=4)
    ctk.CTkLabel(inner, text=icon, font=ctk.CTkFont(size=22)).pack(pady=(0,1))
    ctk.CTkLabel(inner, text=title, font=ctk.CTkFont(size=12, weight="bold"), text_color="#aa2020").pack()
    ctk.CTkLabel(inner, text=desc, font=ctk.CTkFont(size=12), text_color="#999999", wraplength=165, justify="center").pack()

for c in range(COLS):
    grid_frame.columnconfigure(c, weight=1, uniform="col")

ctk.CTkLabel(home_page, text="SCAN STATISTICS",
    font=ctk.CTkFont(size=13, weight="bold"), text_color="#aa2020").pack(pady=(6, 2), anchor="w")

stats_frame = ctk.CTkFrame(home_page, fg_color="#1e1e1e", corner_radius=12)
stats_frame.pack(fill="x", pady=(2, 0))

stats_inner = ctk.CTkFrame(stats_frame, fg_color="transparent")
stats_inner.pack(expand=True, pady=6)

total_scans_label = ctk.CTkLabel(stats_inner, text="Total Scans: 0", font=ctk.CTkFont(size=14), text_color="#aaaaaa")
total_scans_label.pack(side="left", padx=30)
last_scan_label = ctk.CTkLabel(stats_inner, text="Last Scan: Never", font=ctk.CTkFont(size=14), text_color="#aaaaaa")
last_scan_label.pack(side="left", padx=30)
last_target_label = ctk.CTkLabel(stats_inner, text="Last Target: —", font=ctk.CTkFont(size=14), text_color="#aaaaaa")
last_target_label.pack(side="left", padx=30)

def refresh_home_stats():
    history = load_history()
    total_scans_label.configure(text=f"Total Scans: {len(history)}")
    if history:
        last = history[-1]
        last_scan_label.configure(text=f"Last Scan: {last['date']}")
        last_target_label.configure(text=f"Last Target: {last['url']}")
    else:
        last_scan_label.configure(text="Last Scan: Never")
        last_target_label.configure(text="Last Target: —")


# ─── TERMS PAGE ─────────────────────────────────────────
terms_back = ctk.CTkButton(terms_page, text="Back", width=100, height=32,
    fg_color="#2a2020", hover_color="#3a2020", font=ctk.CTkFont(size=13), command=show_home)
terms_back.pack(anchor="w", pady=(5, 10))
terms_content = ctk.CTkFrame(terms_page, fg_color="#1e1e1e", corner_radius=12)
terms_content.pack(fill="x", pady=5, padx=5)
ctk.CTkLabel(terms_content, text="Terms & Conditions",
    font=ctk.CTkFont(size=24, weight="bold"), text_color="#aa2020").pack(pady=(15, 5), padx=20, anchor="w")
ctk.CTkLabel(terms_content, text="""
1. Authorized Use Only
Gadfly is designed for use by authorized security professionals, developers, and QA engineers. You must have explicit written permission from the system owner before scanning any target.

2. No Liability
Gadfly and its developer (Parth) are not responsible for any damages, data loss, or legal consequences resulting from the use or misuse of this tool.

3. Ethical Use
This tool must only be used for legitimate security testing, vulnerability assessment, and educational purposes.

4. Accuracy Disclaimer
Gadfly performs automated black-box testing and may produce false positives or miss certain vulnerabilities.

5. Data Privacy
Gadfly does not transmit any scan data, results, or target information to external servers.

6. Updates & Changes
These terms may be updated at any time without prior notice.
""", font=ctk.CTkFont(size=13), text_color="#aaaaaa", justify="left", wraplength=900).pack(pady=(5, 20), padx=20, anchor="w")

# ─── PRIVACY PAGE ───────────────────────────────────────
privacy_back = ctk.CTkButton(privacy_page, text="Back", width=100, height=32,
    fg_color="#2a2020", hover_color="#3a2020", font=ctk.CTkFont(size=13), command=show_home)
privacy_back.pack(anchor="w", pady=(5, 10))
privacy_content = ctk.CTkFrame(privacy_page, fg_color="#1e1e1e", corner_radius=12)
privacy_content.pack(fill="x", pady=5, padx=5)
ctk.CTkLabel(privacy_content, text="Privacy Policy",
    font=ctk.CTkFont(size=24, weight="bold"), text_color="#aa2020").pack(pady=(15, 5), padx=20, anchor="w")
ctk.CTkLabel(privacy_content, text="""
1. No Data Collection
Gadfly does not collect, store, or transmit any personal data, scan results, or usage information to any external server.

2. Local Storage Only
Scan history is stored locally in a scan_history.json file on your device.

3. No Telemetry
Gadfly contains no analytics, tracking, or telemetry of any kind.

4. Target Data
Any URLs entered into Gadfly are used solely to perform the requested security scan.

5. Third Party Libraries
Gadfly uses open source Python libraries. Please review their documentation for privacy information.

6. Contact
For privacy concerns, please contact the developer through the project repository.
""", font=ctk.CTkFont(size=13), text_color="#aaaaaa", justify="left", wraplength=900).pack(pady=(5, 20), padx=20, anchor="w")

# ─── SCAN PAGE ──────────────────────────────────────────
back_btn = ctk.CTkButton(scan_page, text="Home", width=100, height=32,
    fg_color="#2a2020", hover_color="#3a2020", font=ctk.CTkFont(size=13), command=show_home)
back_btn.pack(anchor="w", pady=(0, 3))

scan_layout = ctk.CTkFrame(scan_page, fg_color="transparent")
scan_layout.pack(fill="both", expand=True)

# ─── SIDEBAR ────────────────────────────────────────────
sidebar = ctk.CTkFrame(scan_layout, fg_color="#1e1e1e", corner_radius=12, width=210)
sidebar.pack(side="left", fill="y", padx=(0, 10), pady=5)
sidebar.pack_propagate(False)

ctk.CTkLabel(sidebar, text="TARGET", font=ctk.CTkFont(size=13, weight="bold"), text_color="#aa2020").pack(pady=(15, 5), padx=10)
url_entry = ctk.CTkEntry(sidebar, width=188, placeholder_text="http://example.com", font=ctk.CTkFont(size=12))
url_entry.pack(pady=5, padx=10)
scan_btn = ctk.CTkButton(sidebar, text="Start Scan", width=188, height=36, fg_color="#aa2020",
    hover_color="#9a3030", font=ctk.CTkFont(size=13, weight="bold"), command=lambda: run_scan())
scan_btn.pack(pady=5, padx=10)

ctk.CTkLabel(sidebar, text="─"*22, text_color="#333333").pack(pady=5)
ctk.CTkLabel(sidebar, text="REPORTS", font=ctk.CTkFont(size=13, weight="bold"), text_color="#aa2020").pack(pady=(5, 5))
save_btn = ctk.CTkButton(sidebar, text="Save TXT", width=188, height=34, fg_color="#333333",
    hover_color="#444444", state="disabled", command=lambda: save_report())
save_btn.pack(pady=4, padx=10)
pdf_btn = ctk.CTkButton(sidebar, text="Save PDF", width=188, height=34, fg_color="#aa2020",
    hover_color="#9a3030", state="disabled", command=lambda: save_pdf_report())
pdf_btn.pack(pady=4, padx=10)
clear_btn = ctk.CTkButton(sidebar, text="Clear Output", width=188, height=34, fg_color="#222222",
    hover_color="#333333", command=lambda: clear_output())
clear_btn.pack(pady=4, padx=10)

ctk.CTkLabel(sidebar, text="─"*22, text_color="#333333").pack(pady=5)
ctk.CTkLabel(sidebar, text="HISTORY", font=ctk.CTkFont(size=13, weight="bold"), text_color="#aa2020").pack(pady=(5, 5))
history_btn = ctk.CTkButton(sidebar, text="View History", width=188, height=34, fg_color="#333333",
    hover_color="#444444", command=lambda: show_history())
history_btn.pack(pady=4, padx=10)
clear_history_btn = ctk.CTkButton(sidebar, text="Clear All History", width=188, height=34,
    fg_color="#aa2020", hover_color="#9a3030", command=lambda: clear_all_history())
clear_history_btn.pack(pady=4, padx=10)

# ─── OUTPUT AREA (CENTER) ───────────────────────────────
paned = tk.PanedWindow(scan_layout, orient=tk.HORIZONTAL, sashwidth=6,
    sashrelief="flat", bg="#aa2020", bd=0)
paned.pack(side="left", fill="both", expand=True, pady=5)

output_frame = ctk.CTkFrame(paned, fg_color="transparent")
paned.add(output_frame, stretch="always", minsize=300)

output_box = ctk.CTkTextbox(output_frame,
    font=ctk.CTkFont(family="Courier", size=14),
    state="disabled", fg_color="#0a0a0a", text_color="#00CC66")
output_box.pack(fill="both", expand=True)

output_box.tag_config("critical", foreground="#FF0000")
output_box.tag_config("high", foreground="#FF8C00")
output_box.tag_config("medium", foreground="#FFD700")
output_box.tag_config("info", foreground="#00FF88")
output_box.tag_config("normal", foreground="#00CC66")
output_box.tag_config("detail", foreground="#555555")

# ─── DETAILS PANEL (RIGHT) ──────────────────────────────
details_frame = ctk.CTkFrame(paned, fg_color="#1a1a1a", corner_radius=12, width=320)
paned.add(details_frame, stretch="never", minsize=200)
details_frame.pack_propagate(False)

ctk.CTkLabel(details_frame, text="FINDING DETAILS",
    font=ctk.CTkFont(size=13, weight="bold"), text_color="#aa2020").pack(pady=(12, 5), padx=10)

ctk.CTkFrame(details_frame, fg_color="#aa2020", height=1).pack(fill="x", padx=10, pady=2)

details_box = ctk.CTkTextbox(details_frame,
    font=ctk.CTkFont(family="Helvetica", size=13),
    state="disabled", fg_color="#1a1a1a", text_color="#aaaaaa",
    wrap="word")
details_box.pack(fill="both", expand=True, padx=8, pady=8)

details_box.tag_config("title", foreground="#aa2020")
details_box.tag_config("label", foreground="#FF8844")
details_box.tag_config("value", foreground="#cccccc")
details_box.tag_config("muted", foreground="#555555")
details_box.tag_config("white", foreground="#ffffff")
details_box.tag_config("dot_red", foreground="#FF4444")
details_box.tag_config("dot_orange", foreground="#FF8C00")
details_box.tag_config("dot_yellow", foreground="#FFD700")

# Default message
details_insert("Select a scan result to view detailed information, impact analysis, and recommendations.\n\n", "muted")
details_insert("─────────────────────\n\n", "muted")
details_insert("How to use:\n", "label")
details_insert("• Run a scan on a target\n• Click on any finding in the output panel\n• Details will appear here\n\n", "value")
details_insert("─────────────────────\n\n", "muted")
details_insert("Severity levels:\n", "label")
details_insert("▲ CRITICAL  — Immediate action required\n", "dot_red")
details_insert("● HIGH      — Address as soon as possible\n", "dot_orange")
details_insert("● MEDIUM    — Plan remediation\n\n", "dot_yellow")

def show_finding_detail(finding_key):
    try:
        from findings_db import FINDINGS
        f = FINDINGS.get(finding_key)
        if not f:
            return
        details_clear()
        details_insert(f["title"] + "\n", "title")
        details_insert("─────────────────────\n\n", "muted")
        details_insert("Description\n", "label")
        details_insert(f["description"] + "\n\n", "value")
        details_insert("Location\n", "label")
        details_insert(f["location"] + "\n\n", "value")
        details_insert("Remediation\n", "label")
        details_insert(f["remediation"] + "\n\n", "value")
        details_insert("Reference\n", "label")
        details_insert(f["reference"] + "\n", "value")
    except:
        pass

# ─── STATUS + PROGRESS ──────────────────────────────────
bottom_frame = ctk.CTkFrame(scan_page, fg_color="transparent")
bottom_frame.pack(fill="x", pady=5)
status_bar = ctk.CTkLabel(bottom_frame, text="Ready", font=ctk.CTkFont(size=13), text_color="gray")
status_bar.pack(anchor="w", pady=2)
progress_bar = ctk.CTkProgressBar(bottom_frame, progress_color="#aa2020")
progress_bar.pack(fill="x", pady=2)
progress_bar.set(0)

# ─── FINDING KEY MAP ────────────────────────────────────
FINDING_KEY_MAP = {
    "Missing security header: X-Frame-Options": "missing_x_frame_options",
    "Missing security header: X-Content-Type-Options": "missing_x_content_type_options",
    "Missing security header: Content-Security-Policy": "missing_csp",
    "Missing security header: Strict-Transport-Security": "missing_hsts",
    "Missing security header: X-XSS-Protection": "missing_xss_protection",
    "CSRF token missing": "csrf_missing",
    "Sensitive routes found": "sensitive_route",
    "Sensitive route found": "sensitive_route",
    "Auth pages found": "auth_page_exposed",
    "Auth page found": "auth_page_exposed",
    "Possible SQLi (GET)": "sqli_detected",
    "Possible SQLi (POST)": "sqli_detected",
    "Possible blind SQLi": "sqli_detected",
    "Reflected XSS (GET)": "xss_detected",
    "Reflected XSS (POST)": "xss_detected",
    "Header-based XSS": "xss_detected",
    "Header-based XSS — Referer/User-Agent reflected": "xss_detected",
    "Sensitive files restricted": "sensitive_file",
    "Sensitive files restricted (exist but blocked)": "sensitive_file",
    "Exposed API endpoint": "idor_api",
    "Exposed API endpoints": "idor_api",
    "Sensitive files exposed": "sensitive_file",
    "Sensitive file exposed": "sensitive_file",
    "debug mode is ON": "debug_mode_on",
    "Telescope exposed": "telescope_exposed",
    "Horizon exposed": "horizon_exposed",
    "Host header injection detected": "host_header_injection",
    "No rate limiting detected": "no_rate_limiting",
    "Cookie missing HttpOnly": "cookie_missing_httponly",
    "Cookie missing Secure": "cookie_missing_secure",
    "Cookie missing SameSite": "cookie_missing_samesite",
    "Subdomains found": "subdomain_found",
    "Subdomain found": "subdomain_found",
    "Forbidden routes": "sensitive_route",
    "Redirecting routes": "sensitive_route",
    "Forbidden API": "idor_api",
    "Livewire detected": "sensitive_route",
    "xmlrpc.php enabled": "auth_page_exposed",
    "WordPress login page": "auth_page_exposed",
    "WordPress admin panel": "sensitive_route",
    "WordPress REST API": "idor_api",
    "WordPress uploads": "sensitive_file",
    "WordPress config": "sensitive_file",
    "WordPress debug log": "sensitive_file",
    "WordPress version info": "sensitive_file",
    "Subdomain found": "subdomain_found",
    "Node.js sensitive files exposed": "sensitive_file",
    "Node.js exposed debug/API routes": "debug_mode_on",
    "CORS wildcard": "csrf_missing",
    "CORS misconfiguration": "csrf_missing",
    "Node/Express detected": "sensitive_route",
    "Django sensitive files exposed": "sensitive_file",
    "Django exposed admin/pages": "auth_page_exposed",
    "Django DEBUG mode is ON": "debug_mode_on",
    "Django ALLOWED_HOSTS": "host_header_injection",
    "Django SECRET_KEY": "sensitive_file",
    "Django version detected": "sensitive_route",
    "composer.json exposed": "laravel_version_exposed",
    "Laravel version found": "laravel_version_exposed",
    "WordPress user enumeration": "wordpress_user_enum",
    "Overall Risk Level": "sensitive_route",
    "Host header injection check failed": "host_header_injection",
}

def on_output_click(event):
    try:
        index = output_box._textbox.index(f"@{event.x},{event.y}")
        line_num = int(index.split(".")[0])
        line_content = output_box._textbox.get(f"{line_num}.0", f"{line_num}.end")
        for keyword, key in FINDING_KEY_MAP.items():
            if keyword.lower() in line_content.lower():
                show_finding_detail(key)
                break
    except:
        pass

output_box._textbox.bind("<Button-1>", on_output_click)

# ─── FUNCTIONS ──────────────────────────────────────────
def load_history():
    if os.path.exists("scan_history.json"):
        with open("scan_history.json", "r") as f:
            return json.load(f)
    return []

def save_to_history(url, critical, high, medium, report_file=""):
    history = load_history()
    entry = {
        "url": url,
        "date": datetime.datetime.now().strftime("%Y-%m-%d %H:%M"),
        "critical": critical,
        "high": high,
        "medium": medium,
        "report_file": report_file
    }
    history.append(entry)
    with open("scan_history.json", "w") as f:
        json.dump(history, f, indent=2)

def confirm_delete_history(index):
    history = load_history()
    if 0 <= index < len(history):
        entry = history[index]
        confirm = messagebox.askyesno(
            "Confirm Delete",
            f"Delete this scan entry?\n\n{entry['date']} — {entry['url']}",
            parent=app
        )
        if confirm:
            history.pop(index)
            with open("scan_history.json", "w") as f:
                json.dump(history, f, indent=2)
            show_history()
            refresh_home_stats()

def show_history():
    if is_scanning[0]:
        return
    history = load_history()
    tb_clear()
    if not history:
        tb_insert("No scan history found.\n", "normal")
        return
    output_box._textbox.configure(state="normal")
    output_box._textbox.insert("end", "="*60 + "\n")
    output_box._textbox.insert("end", "  SCAN HISTORY\n")
    output_box._textbox.insert("end", "="*60 + "\n\n")
    for i, entry in enumerate(reversed(history)):
        real_index = len(history) - 1 - i
        output_box._textbox.insert("end", f"  {i+1}.  {entry['date']}  —  {entry['url']}\n")
        output_box._textbox.insert("end", f"      Critical: {entry['critical']}   High: {entry['high']}   Medium: {entry['medium']}   ")
        dl_btn = ctk.CTkButton(output_box._textbox, text="📄 PDF", width=70, height=22,
            fg_color="#333333", hover_color="#555555", font=ctk.CTkFont(size=10),
            command=lambda e=entry: download_history_pdf(e))
        output_box._textbox.window_create("end", window=dl_btn)
        output_box._textbox.insert("end", "  ")
        del_btn = ctk.CTkButton(output_box._textbox, text="❌", width=36, height=22,
            fg_color="#1a0000", hover_color="#FF0000", font=ctk.CTkFont(size=11),
            command=lambda idx=real_index: confirm_delete_history(idx))
        output_box._textbox.window_create("end", window=del_btn)
        output_box._textbox.insert("end", "\n\n")
    output_box._textbox.insert("end", "="*60 + "\n")
    output_box._textbox.configure(state="disabled")
    output_box._textbox.see("end")

def download_history_pdf(entry):
    file_path = filedialog.asksaveasfilename(
        defaultextension=".pdf",
        filetypes=[("PDF files", "*.pdf")],
        initialfile=f"gadfly_{entry['url'].replace('http://','').replace('https://','').replace('/','_')}.pdf"
    )
    if not file_path:
        return
    # ── Load saved report content ──
    content = ""
    report_file = entry.get("report_file", "")
    if report_file and os.path.exists(report_file):
        try:
            with open(report_file, "r", encoding="utf-8") as f:
                content = f.read()
        except:
            pass
    generate_pdf(
        file_path=file_path,
        scan_target=entry["url"],
        scan_date=entry["date"],
        critical=entry["critical"],
        high=entry["high"],
        medium=entry["medium"],
        content=content
    )
    tb_insert(f"\n[*] PDF exported: {file_path}\n", "normal")

def clear_all_history():
    if is_scanning[0]:
        return
    confirm = messagebox.askyesno("Confirm", "Clear all scan history?", parent=app)
    if not confirm:
        return
    if os.path.exists("scan_history.json"):
        os.remove("scan_history.json")
    tb_clear()
    tb_insert("All scan history cleared.\n", "normal")
    refresh_home_stats()

def generate_pdf(file_path, scan_target, scan_date, critical, high, medium, content):
    from reportlab.platypus import BaseDocTemplate, Frame, PageTemplate, KeepTogether
    from reportlab.lib.units import inch
    from reportlab.pdfgen import canvas as rl_canvas

    PAGE_W, PAGE_H = A4
    MARGIN = 0.75 * inch
    HEADER_H = 1.1 * inch

    # ── Colors ──
    C_RED       = colors.HexColor("#CC0000")
    C_DARKRED   = colors.HexColor("#8B0000")
    C_DARK      = colors.HexColor("#1a1a1a")
    C_MID       = colors.HexColor("#555555")
    C_LIGHT     = colors.HexColor("#f5f5f5")
    C_WHITE     = colors.white
    C_CRIT      = colors.HexColor("#CC0000")
    C_HIGH      = colors.HexColor("#FF4444")
    C_MED       = colors.HexColor("#CC6600")
    C_LOW       = colors.HexColor("#2E7D32")
    C_ROW1      = colors.HexColor("#fff5f5")
    C_ROW2      = colors.HexColor("#ffffff")
    C_BORDER    = colors.HexColor("#dddddd")

    total = (critical if isinstance(critical, int) else 0) + \
            (high if isinstance(high, int) else 0) + \
            (medium if isinstance(medium, int) else 0)

    if isinstance(critical, int):
        if critical > 0:   verdict, v_color, badge_bg = "Critical Risk",  C_CRIT, colors.HexColor("#3a0000")
        elif high > 0:     verdict, v_color, badge_bg = "High Risk",       C_HIGH, colors.HexColor("#3a1000")
        elif medium > 0:   verdict, v_color, badge_bg = "Medium Risk",     C_MED,  colors.HexColor("#2a1800")
        else:              verdict, v_color, badge_bg = "Low Risk",        C_LOW,  colors.HexColor("#0a1f0a")
    else:
        verdict, v_color, badge_bg = "Scan Complete", C_MID, colors.HexColor("#1a1a1a")

    # ── Styles ──
    def sty(name, **kw):
        return ParagraphStyle(name, **kw)

    s_body     = sty("body",    fontSize=10, fontName="Helvetica",      textColor=C_DARK,  leading=15, spaceAfter=6)
    s_section  = sty("sec",     fontSize=13, fontName="Helvetica-Bold", textColor=C_DARK,  spaceBefore=14, spaceAfter=6)
    s_label    = sty("lbl",     fontSize=9,  fontName="Helvetica-Bold", textColor=C_MID)
    s_th       = sty("th",      fontSize=9,  fontName="Helvetica-Bold", textColor=C_WHITE)
    s_td       = sty("td",      fontSize=9,  fontName="Helvetica",      textColor=C_DARK,  leading=13)
    s_td_red   = sty("tdr",     fontSize=9,  fontName="Helvetica-Bold", textColor=C_CRIT)
    s_td_high  = sty("tdh",     fontSize=9,  fontName="Helvetica-Bold", textColor=C_HIGH)
    s_td_med   = sty("tdm",     fontSize=9,  fontName="Helvetica-Bold", textColor=C_MED)
    s_td_low   = sty("tdl",     fontSize=9,  fontName="Helvetica-Bold", textColor=C_LOW)
    s_disc     = sty("disc",    fontSize=8,  fontName="Helvetica-Oblique", textColor=C_MID, leading=12)
    s_verdict  = sty("verd",    fontSize=11, fontName="Helvetica-Bold", textColor=v_color, spaceAfter=4)

    table_style_base = TableStyle([
        ("BACKGROUND",   (0,0), (-1,0),  C_RED),
        ("ROWBACKGROUNDS",(0,1),(-1,-1), [C_ROW1, C_ROW2]),
        ("BOX",          (0,0), (-1,-1), 0.5, C_BORDER),
        ("INNERGRID",    (0,0), (-1,-1), 0.3, C_BORDER),
        ("TOPPADDING",   (0,0), (-1,-1), 6),
        ("BOTTOMPADDING",(0,0), (-1,-1), 6),
        ("LEFTPADDING",  (0,0), (-1,-1), 8),
        ("RIGHTPADDING", (0,0), (-1,-1), 8),
        ("VALIGN",       (0,0), (-1,-1), "TOP"),
    ])

    def ruled_section(title):
        return [
            Paragraph(title, s_section),
            HRFlowable(width="100%", thickness=1.5, color=C_RED, spaceAfter=8),
        ]

    def sev_para(sev):
        m = {"CRITICAL": s_td_red, "HIGH": s_td_high, "MEDIUM": s_td_med, "LOW": s_td_low}
        return Paragraph(sev, m.get(sev, s_td))

    # ── Header & footer drawn on every page ──
    def draw_page(canv, doc):
        canv.saveState()
        # Dark header band
        canv.setFillColor(C_DARK)
        canv.rect(0, PAGE_H - HEADER_H, PAGE_W, HEADER_H, fill=1, stroke=0)
        # Red accent line
        canv.setFillColor(C_RED)
        canv.rect(0, PAGE_H - HEADER_H - 3, PAGE_W, 3, fill=1, stroke=0)
        # Logo shield polygon (scaled down)
        # Shield polygon — larger and vertically centered
        # Shield — centered vertically in header
        shield_cx = MARGIN + 30
        shield_cy = PAGE_H - HEADER_H + (HEADER_H / 2)
        sw, sh = 44, 52
        # Draw shield shape manually centered
        path = canv.beginPath()
        path.moveTo(shield_cx - sw/2, shield_cy + sh/2)      # bottom left
        path.lineTo(shield_cx - sw/2, shield_cy)              # mid left
        path.lineTo(shield_cx - sw/2, shield_cy - sh/2 + 8)  # top left
        path.lineTo(shield_cx, shield_cy - sh/2)              # top center
        path.lineTo(shield_cx + sw/2, shield_cy - sh/2 + 8)  # top right
        path.lineTo(shield_cx + sw/2, shield_cy)              # mid right
        path.lineTo(shield_cx, shield_cy + sh/2)              # bottom point
        path.close()
        canv.setFillColor(C_DARKRED)
        canv.setStrokeColor(C_RED)
        canv.setLineWidth(1.5)
        canv.drawPath(path, fill=1, stroke=1)
        # GF text centered inside shield
        canv.setFillColor(C_RED)
        canv.setFont("Helvetica-Bold", 16)
        canv.drawCentredString(shield_cx, shield_cy - 5, "GF")
        # Title text to the right of shield
        text_x = shield_cx + sw/2 + 14
        canv.setFillColor(C_WHITE)
        canv.setFont("Helvetica-Bold", 20)
        canv.drawString(text_x, PAGE_H - HEADER_H + HEADER_H/2 + 10, "Gadfly Security Report")
        canv.setFont("Helvetica", 9)
        canv.setFillColor(colors.HexColor("#aaaaaa"))
        canv.drawString(text_x, PAGE_H - HEADER_H + HEADER_H/2 - 6, f"Generated: {scan_date}")
        canv.drawString(text_x, PAGE_H - HEADER_H + HEADER_H/2 - 18, f"Target: {scan_target}")
        # Badge
        bw, bh = 1.5*inch, 0.65*inch
        bx = PAGE_W - MARGIN - bw
        by = PAGE_H - HEADER_H + (HEADER_H - bh) / 2
        canv.setFillColor(badge_bg)
        canv.roundRect(bx, by, bw, bh, 6, fill=1, stroke=0)
        canv.setStrokeColor(v_color)
        canv.setLineWidth(1)
        canv.roundRect(bx, by, bw, bh, 6, fill=0, stroke=1)
        canv.setFillColor(v_color)
        canv.setFont("Helvetica-Bold", 9)
        canv.drawCentredString(bx + bw/2, by + bh/2 + 5, verdict)
        canv.setFont("Helvetica", 8)
        canv.setFillColor(colors.HexColor("#aaaaaa"))
        canv.drawCentredString(bx + bw/2, by + bh/2 - 7, f"{total} findings")
        # Footer
        canv.setFillColor(colors.HexColor("#888888"))
        canv.setFont("Helvetica", 8)
        canv.drawString(MARGIN, 0.45*inch, "Gadfly security report  |  by Parth  |  v1.0.0")
        canv.drawRightString(PAGE_W - MARGIN, 0.45*inch, f"Page {doc.page}")
        canv.setStrokeColor(C_BORDER)
        canv.setLineWidth(0.5)
        canv.line(MARGIN, 0.55*inch, PAGE_W - MARGIN, 0.55*inch)
        canv.restoreState()

    frame = Frame(MARGIN, 0.75*inch, PAGE_W - 2*MARGIN, PAGE_H - HEADER_H - 0.9*inch - 3, id="body")
    template = PageTemplate(id="main", frames=[frame], onPage=draw_page)
    doc = BaseDocTemplate(file_path, pagesize=A4, pageTemplates=[template])

    story = []

    # ── Executive Summary ──
    story += ruled_section("Executive Summary")
    story.append(Paragraph(
        f"This automated security assessment was performed against <b>{scan_target}</b> "
        f"using Gadfly v1.0.0. The scan identified a total of <b>{total} findings</b> across "
        f"multiple security categories.",
        s_body))
    story.append(Paragraph(f"Verdict: {verdict} — {total} total findings", s_verdict))
    story.append(Spacer(1, 8))

    # Summary table
    sum_data = [
        [Paragraph("Severity", s_th), Paragraph("Count", s_th)],
        [sev_para("CRITICAL"), Paragraph(str(critical), s_td)],
        [sev_para("HIGH"),     Paragraph(str(high),     s_td)],
        [sev_para("MEDIUM"),   Paragraph(str(medium),   s_td)],
        [Paragraph("TOTAL", sty("tot", fontSize=9, fontName="Helvetica-Bold", textColor=C_DARK)),
         Paragraph(str(total), sty("tot2", fontSize=9, fontName="Helvetica-Bold", textColor=C_DARK))],
    ]
    sum_table = Table(sum_data, colWidths=[2.5*inch, 1.2*inch])
    sum_table.setStyle(table_style_base)
    story.append(sum_table)
    story.append(Spacer(1, 16))

    # ── Scan Results ──
    story += ruled_section("Scan Results")

    if content:
        from findings_db import FINDINGS
        finding_key_map = {
            "Missing security header: X-Frame-Options": "missing_x_frame_options",
            "Missing security header: X-Content-Type-Options": "missing_x_content_type_options",
            "Missing security header: Content-Security-Policy": "missing_csp",
            "Missing security header: Strict-Transport-Security": "missing_hsts",
            "Missing security header: X-XSS-Protection": "missing_xss_protection",
            "CSRF token missing": "csrf_missing",
            "Sensitive routes found": "sensitive_route",
            "Sensitive route found": "sensitive_route",
            "Auth pages found": "auth_page_exposed",
            "Auth page found": "auth_page_exposed",
            "Possible SQLi (GET)": "sqli_detected",
            "Possible SQLi (POST)": "sqli_detected",
            "Possible blind SQLi": "sqli_detected",
            "Reflected XSS (GET)": "xss_detected",
            "Reflected XSS (POST)": "xss_detected",
            "Header-based XSS": "xss_detected",
            "Exposed API endpoints": "idor_api",
            "Exposed API endpoint": "idor_api",
            "Sensitive files exposed": "sensitive_file",
            "Sensitive file exposed": "sensitive_file",
            "Sensitive files restricted": "sensitive_file",
            "Forbidden routes": "sensitive_route",
            "Forbidden API endpoints": "idor_api",
            "debug mode is ON": "debug_mode_on",
            "Django DEBUG mode is ON": "debug_mode_on",
            "Node.js stack trace": "debug_mode_on",
            "Telescope exposed": "telescope_exposed",
            "Horizon exposed": "horizon_exposed",
            "Host header injection detected": "host_header_injection",
            "No rate limiting detected": "no_rate_limiting",
            "Cookie missing HttpOnly": "cookie_missing_httponly",
            "Cookie missing Secure": "cookie_missing_secure",
            "Cookie missing SameSite": "cookie_missing_samesite",
            "Subdomains found": "subdomain_found",
            "Subdomain found": "subdomain_found",
            "Node.js sensitive files exposed": "sensitive_file",
            "Node.js exposed debug/API routes": "debug_mode_on",
            "Django sensitive files exposed": "sensitive_file",
            "Django exposed admin": "auth_page_exposed",
            "WordPress exposed": "auth_page_exposed",
            "WordPress sensitive": "sensitive_file",
            "WordPress version": "sensitive_file",
            "WordPress plugins": "sensitive_route",
            "WordPress themes": "sensitive_route",
            "composer.json exposed": "laravel_version_exposed",
            "Laravel version found": "laravel_version_exposed",
            "WordPress user enumeration": "wordpress_user_enum",
            "WordPress exposed": "wordpress_exposed",
        }

        found_any = False
        for line in content.split("\n"):
            line = line.strip()
            if not line:
                continue
            clean = line.replace("🔴","").replace("🟡","").replace("🟢","").replace("🟠","").replace("⚠","").replace("▲","").strip()

            sev = None
            if "[CRITICAL]" in line:   sev = "CRITICAL"
            elif "[HIGH]" in line:     sev = "HIGH"
            elif "[MEDIUM]" in line:   sev = "MEDIUM"

            if sev:
                matched_key = None
                for keyword, key in finding_key_map.items():
                    if keyword.lower() in line.lower():
                        matched_key = key
                        break

                finding_text = clean.replace(f"[{sev}]","").strip()
                f = FINDINGS.get(matched_key) if matched_key else None

                block = []
                block.append(Spacer(1, 6))
                block.append(Paragraph(f"[{sev}]  {finding_text}", {
                    "CRITICAL": s_td_red, "HIGH": s_td_high, "MEDIUM": s_td_med
                }[sev]))
                block.append(HRFlowable(width="100%", thickness=0.5, color=C_BORDER, spaceAfter=4))

                if f:
                    block.append(Paragraph(f"<b>Description:</b>  {f['description']}", s_td))
                    block.append(Spacer(1, 4))
                    block.append(Paragraph(f"<b>Location:</b>  {f['location']}", s_td))
                    block.append(Spacer(1, 4))
                    block.append(Paragraph(f"<b>Remediation:</b>  {f['remediation']}", s_td))
                    block.append(Spacer(1, 4))
                    block.append(Paragraph(f"<b>Reference:</b>  {f['reference']}", s_td))
                else:
                    block.append(Paragraph("No additional details available.", s_td))

                block.append(Spacer(1, 10))
                story.append(KeepTogether(block))
                found_any = True

        if not found_any:
            story.append(Paragraph("No findings detected during this scan.", s_body))
    else:
        story.append(Paragraph("Scan content not available for this report.", s_body))

    story.append(Spacer(1, 16))

    # ── Recommended Actions ──
    story += ruled_section("Recommended Actions")
    recs = []
    if content:
        if "CSRF token missing"        in content: recs.append("Add CSRF tokens to all forms. Ensure Laravel VerifyCsrfToken middleware is active.")
        if "Missing security header"   in content: recs.append("Implement missing HTTP security headers via Laravel middleware.")
        if "debug mode is ON"          in content: recs.append("Set APP_DEBUG=false in production .env immediately.")
        if "Sensitive route found"     in content or "Auth page found" in content: recs.append("Restrict admin routes by IP and implement two-factor authentication.")
        if "No rate limiting"          in content: recs.append("Apply rate limiting to login endpoints using Laravel throttle middleware.")
        if "Cookie missing"            in content: recs.append("Set HttpOnly, Secure, and SameSite flags in Laravel session configuration.")
        if "Sensitive file exposed"    in content: recs.append("Remove sensitive files from public web root immediately.")
        if "Telescope exposed"         in content or "Horizon exposed" in content: recs.append("Restrict Telescope and Horizon access to authenticated admins only.")
        if "Host header injection"     in content: recs.append("Validate and whitelist Host header values in application configuration.")

    if recs:
        rec_data = [[Paragraph("#", s_th), Paragraph("Action", s_th)]]
        for idx, rec in enumerate(recs, 1):
            rec_data.append([Paragraph(str(idx), s_td), Paragraph(rec, s_td)])
        rec_table = Table(rec_data, colWidths=[0.4*inch, 6.1*inch])
        rec_table.setStyle(table_style_base)
        story.append(rec_table)
    else:
        story.append(Paragraph("No specific recommendations. Continue regular security audits.", s_body))

    story.append(Spacer(1, 16))

    # ── Conclusion ──
    story += ruled_section("Conclusion")
    story.append(Paragraph(
        f"This assessment of <b>{scan_target}</b> was completed on <b>{scan_date}</b>. "
        "Findings presented here represent automated black-box testing results and should be used "
        "as a starting point for a comprehensive security review. All issues should be independently "
        "verified and prioritized based on the specific application context.",
        s_body))
    story.append(Spacer(1, 20))

    # ── Disclaimer ──
    story.append(HRFlowable(width="100%", thickness=0.5, color=C_BORDER, spaceAfter=8))
    story.append(Paragraph("Disclaimer", sty("dt", fontSize=9, fontName="Helvetica-Bold", textColor=C_MID, spaceAfter=3)))
    story.append(Paragraph(
        "This report is generated through automated analysis and is intended for informational purposes only. "
        "Findings may contain false positives or false negatives and should be independently verified. "
        "This report does not constitute a complete security audit or guarantee the security of the assessed application.",
        s_disc))

    doc.build(story)

def save_pdf_report():
    content = output_box.get("0.0", "end").strip()
    if not content:
        return
    import re
    scan_target = url_entry.get().strip()
    if not scan_target:
        for line in content.split("\n"):
            if "Starting scan on:" in line:
                scan_target = line.replace("[*] Starting scan on:", "").strip()
                break
    scan_date = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    _url = scan_target.replace("https://","").replace("http://","").split("/")[0]
    _url = re.sub(r"^www\.", "", _url)
    _url = _url.rsplit(".", 1)[0]
    clean_name = re.sub(r"[^a-zA-Z0-9_-]", "_", _url)
    file_path = filedialog.asksaveasfilename(
        defaultextension=".pdf",
        filetypes=[("PDF files", "*.pdf"), ("All files", "*.*")],
        initialfile=f"gadfly_report_{clean_name}.pdf"
    )
    if not file_path:
        return
    generate_pdf(
        file_path=file_path,
        scan_target=scan_target,
        scan_date=scan_date,
        critical=critical_count[0],
        high=high_count[0],
        medium=medium_count[0],
        content=content
    )
    tb_insert("\n[*] PDF saved to: " + file_path + "\n")

def clear_output():
    if is_scanning[0]:
        return
    tb_clear()
    url_entry.delete(0, "end")
    status_bar.configure(text="Ready", text_color="gray")
    progress_bar.set(0)

def save_report():
    content = output_box.get("1.0", "end")
    if not content.strip():
        return
    file_path = filedialog.asksaveasfilename(
        defaultextension=".txt",
        filetypes=[("Text files", "*.txt"), ("All files", "*.*")],
        initialfile="gadfly_report.txt"
    )
    if file_path:
        with open(file_path, "w", encoding="utf-8") as f:
            f.write(content)
        tb_insert("\n[*] Report saved to: " + file_path + "\n")

def run_scan():
    url = url_entry.get().strip()
    if not url:
        return
    if not url.startswith("http://") and not url.startswith("https://"):
        url = "http://" + url
        url_entry.delete(0, "end")
        url_entry.insert(0, url)

    # ── Validate URL has a real domain ──
    import re
    domain = url.replace("https://", "").replace("http://", "").split("/")[0]
    if not re.match(r'^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z]{2,})+$', domain):
        messagebox.showerror("Invalid URL", f"'{domain}' is not a valid domain.\n\nExample: https://example.com", parent=app)
        return
    critical_count[0] = 0
    high_count[0] = 0
    medium_count[0] = 0
    is_scanning[0] = True
    tb_clear()
    tb_insert("[*] Starting scan on: " + url + "\n")
    scan_btn.configure(state="disabled", text="Scanning...")
    save_btn.configure(state="disabled")
    pdf_btn.configure(state="disabled")
    history_btn.configure(state="disabled")
    clear_history_btn.configure(state="disabled")
    clear_btn.configure(state="disabled")
    url_entry.configure(state="disabled")
    status_bar.configure(text="Scanning " + url + "...", text_color="#FFD700")
    progress_bar.set(0)

    def scan_thread():
        process = subprocess.Popen(
            [sys.executable, "gadfly.py"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True
        )
        process.stdin.write(url + "\n")
        process.stdin.flush()
        total_modules = 14
        current = 0
        for line in process.stdout:
            if "[*]" in line and "..." in line:
                current += 1
                progress_bar.set(current / total_modules)
            if "Target is unreachable" in line or "does not exist" in line:
                tb_insert("❌ " + line, "critical")
            elif "[CRITICAL]" in line:
                critical_count[0] += 1
                tb_insert("⚠ " + line, "critical")
            elif "[HIGH]" in line:
                high_count[0] += 1
                tb_insert("🔴 " + line, "high")
            elif "[MEDIUM]" in line:
                medium_count[0] += 1
                tb_insert("🟡 " + line, "medium")
            elif "[INFO]" in line:
                tb_insert("🟢 " + line, "info")
            elif line.strip().startswith("Description") or line.strip().startswith("Location") or line.strip().startswith("Remediation") or line.strip().startswith("Reference"):
                pass
            else:
                tb_insert(line, "normal")
        status_bar.configure(text="Scan complete — " + url, text_color="#00FF88")
        tb_insert("\n" + "="*50 + "\n", "normal")
        tb_insert("SCAN SUMMARY\n", "normal")
        tb_insert(f"  Critical: {critical_count[0]}\n", "critical")
        tb_insert(f"  High: {high_count[0]}\n", "high")
        tb_insert(f"  Medium: {medium_count[0]}\n", "medium")
        tb_insert("="*50 + "\n", "normal")
        progress_bar.set(1)
        is_scanning[0] = False
        scan_btn.configure(state="normal", text="Start Scan")
        save_btn.configure(state="normal")
        pdf_btn.configure(state="normal")
        history_btn.configure(state="normal")
        clear_history_btn.configure(state="normal")
        clear_btn.configure(state="normal")
        url_entry.configure(state="normal")
        # ── Auto-save scan report ──
        report_path = ""
        try:
            import re as _re
            os.makedirs("reports", exist_ok=True)
            _url = url.replace("https://","").replace("http://","").split("/")[0]
            _url = _re.sub(r"^www\.", "", _url)
            _url = _re.sub(r"[^a-zA-Z0-9_-]", "_", _url)
            _date = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
            report_path = f"reports/{_url}_{_date}.txt"
            content = output_box.get("0.0", "end")
            with open(report_path, "w", encoding="utf-8") as f:
                f.write(content)
        except:
            pass
        save_to_history(url, critical_count[0], high_count[0], medium_count[0], report_path)
        refresh_home_stats()

    threading.Thread(target=scan_thread, daemon=True).start()

url_entry.bind("<Return>", lambda event: run_scan())

# ─── LAUNCH ─────────────────────────────────────────────
def on_app_close():
    content = notes_box.get("1.0", "end-1c")
    if content and content != "Notes / To-do...":
        with open(NOTES_FILE, "w") as f:
            f.write(content)
    app.destroy()

app.protocol("WM_DELETE_WINDOW", on_app_close)
show_home()
app.after(100, show_splash)
app.mainloop()