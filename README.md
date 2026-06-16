<p align="center">
  <img src="assets/logo.png" alt="Gadfly Logo" width="120"/>
</p>

# 🪰 Gadfly — Black-Box Web Security Scanner

![Python](https://img.shields.io/badge/Python-3.12-blue?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-red?style=flat-square)
![Version](https://img.shields.io/badge/Version-1.0.0-darkred?style=flat-square)
![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey?style=flat-square)

> A powerful black-box web security scanner for PHP, Node.js, and Python web applications — built with a dark, minimal GUI.

---

## 🖼 Screenshots

### Splash Screen
![Splash](assets/splash.png)

### Home Page
![Home](assets/home.png)

### Notes /To-dO
![PDF Report](assets/notes.png)

### Scan in Action
![Scan](assets/scan.png)

### Scan History
![History](assets/history.png)

### TXT Report
![TXT Report](assets/txt_report.png)

### PDF Report
![PDF Report](assets/pdf_report.png)

---

## 📸 Overview

Gadfly is a desktop-based security scanning tool designed for developers, QA engineers, and security professionals. It performs automated black-box checks against web applications and highlights potential security concerns that require further investigation.

---

## ⚡ Features

| Module | Description |
|---|---|
| 🔍 Route Scanner | Discovers hidden and sensitive routes |
| 🔰 Header Analysis | Detects missing security headers |
| 🔒 CSRF Detection | Checks CSRF token protection |
| 💉 SQLi Probe | Tests for SQL injection vectors |
| ⚡ XSS Probe | Detects cross-site scripting risks |
| 🍪 Cookie Security | Checks HttpOnly, Secure, SameSite flags |
| 🌐 Subdomain Scan | Enumerates subdomains |
| 🔑 Auth Detection | Finds exposed login panels |
| 📁 File Exposure | Detects exposed .env, .git, config files |
| 🧩 Multi-Framework | Laravel · WordPress · Node/Express · Django |
| ⚙ Rate Limiting | Tests brute force protection |
| 🔗 Host Injection | Checks host header injection |
| 📊 AI Analysis | Smart rule-based risk assessment |
| 🔎 IDOR / API Scan | Detects exposed API endpoints |

---

## 🛠 Installation

### Prerequisites
- Python 3.12+
- pip

### Steps

```bash
# Clone the repository
git clone https://github.com/parthg911/Gadfly
cd Gadfly

# Install dependencies
pip install -r requirements.txt

# Run Gadfly
python gadfly_gui.py
```

---

## 🚀 Usage

1. Launch Gadfly with `python gadfly_gui.py`
2. Enter a target URL (e.g. `http://example.com`)
3. Click **Start Scan**
4. Click any finding in the output panel to view details in the right panel
5. Export results as **PDF** or **TXT** report

---

## 📁 Project Structure

```
Gadfly/
├── gadfly_gui.py       # Main GUI application
├── gadfly.py           # Core scanning engine
├── findings_db.py      # Finding details database
├── requirements.txt    # Dependencies
└── README.md
```

---

## 📄 Reports

- **PDF Report** — Professional report with executive summary, findings, remediation steps, and risk verdict
- **TXT Report** — Raw scan output saved automatically to `reports/` after every scan
- **Scan History** — View, re-export, and manage past scans from the History panel

---

## ⚠ Disclaimer

Gadfly is designed for **authorized security testing only**. You must have explicit written permission from the system owner before scanning any target. The developer is not responsible for any misuse or damages caused by this tool.

---

## 📜 License

MIT License — see [LICENSE](LICENSE) for details.

---

## 👤 Author

**Parth** — v1.0.0  
[GitHub](https://github.com/parthg911)
