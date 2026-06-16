import sys
sys.stdout.reconfigure(line_buffering=True)

import requests
import re
import urllib.parse
import os
import datetime
from findings_db import format_finding

HEADERS = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"}

TARGET = ""
report = None
findings = [0]

# ── Grouped findings collector ──────────────────────────────────────────────
# Structure: { finding_key: { "severity": "[!]", "label": "...", "items": [] } }
grouped_findings = {}

def collect(finding_key, severity, label, item):
    """Buffer a finding item. Flushed to output at end of each scan section."""
    if finding_key not in grouped_findings:
        grouped_findings[finding_key] = {"severity": severity, "label": label, "items": []}
    if item not in grouped_findings[finding_key]["items"]:
        grouped_findings[finding_key]["items"].append(item)

def flush_findings(report, keys=None):
    """Print and write all buffered findings for the given keys (or all if None)."""
    target_keys = keys if keys else list(grouped_findings.keys())
    for key in target_keys:
        if key not in grouped_findings:
            continue
        entry = grouped_findings[key]
        sev = entry["severity"]
        label = entry["label"]
        items = entry["items"]
        if not items:
            continue

        # Severity prefix
        if sev == "[!!!]":
            prefix = "[CRITICAL]"
        elif sev == "[!]":
            prefix = "[HIGH]"
        elif sev == "[~]":
            prefix = "[MEDIUM]"
        else:
            prefix = "[INFO]"

        header = f"{prefix} {label} ({len(items)} found):"
        print(header)
        report.write(header + "\n")

        for item in items:
            line = f"  - {item}"
            print(line)
            report.write(line + "\n")

        # Print finding description once
        details = format_finding(key)
        if details:
            print(details)
            report.write(details + "\n")

        print("")
        report.write("\n")
        findings[0] += 1

        # Clear after flush
        grouped_findings[key]["items"] = []

# ── Standard log (non-grouped, one-off messages) ────────────────────────────
def progress(msg):
    print("[*] " + msg + "...")

def is_real_page(response):
    if len(response.text) < 200:
        return False
    soft_404_signs = ["page not found", "404", "not found", "error", "no page", "doesn't exist"]
    if any(sign in response.text.lower() for sign in soft_404_signs):
        return False
    return True

def log(msg, report, finding_key=None):
    if msg.startswith("[!!!]"):
        msg = "[CRITICAL] " + msg[5:].strip()
    elif msg.startswith("[!]"):
        msg = "[HIGH] " + msg[3:].strip()
    elif msg.startswith("[~]"):
        msg = "[MEDIUM] " + msg[3:].strip()
    elif msg.startswith("[+]"):
        msg = "[INFO] " + msg[3:].strip()
    print(msg)
    report.write(msg + "\n")
    if finding_key:
        details = format_finding(finding_key)
        if details:
            print(details)
            report.write(details + "\n")
            print("")
            report.write("\n")
    if "[CRITICAL]" in msg or "[HIGH]" in msg or "[MEDIUM]" in msg:
        findings[0] += 1

# ── Scan functions ───────────────────────────────────────────────────────────

def check_connection(url, report):
    try:
        response = requests.get(url, timeout=5, headers=HEADERS)
        log("[+] Target is reachable. Status: " + str(response.status_code), report)
        return True
    except Exception as e:
        log("[!!!] Target unreachable: " + str(e), report)
        return False

def recon(url, report):
    try:
        response = requests.get(url, timeout=5, headers=HEADERS)
        log("--- Recon ---", report)
        for key, value in response.headers.items():
            log("[H] " + key + ": " + value, report)
        security_headers = {
            "X-Frame-Options": "missing_x_frame_options",
            "X-Content-Type-Options": "missing_x_content_type_options",
            "Content-Security-Policy": "missing_csp",
            "Strict-Transport-Security": "missing_hsts",
            "X-XSS-Protection": "missing_xss_protection"
        }
        missing = []
        for header, key in security_headers.items():
            if header not in response.headers:
                missing.append(header)
                collect(key, "[!]", f"Missing security header: {header}", url)
        for key in security_headers.values():
            flush_findings(report, [key])
    except Exception as e:
        log("[!] Recon failed: " + str(e), report)

def scan_routes(url, report):
    log("--- Route Scan ---", report)
    common_routes = ["/admin", "/login", "/register", "/dashboard", "/api", "/api/user", "/.env", "/config", "/storage", "/backup"]
    for route in common_routes:
        try:
            response = requests.get(url + route, timeout=5, headers=HEADERS)
            if response.status_code == 200 and is_real_page(response):
                if any(x in route for x in ["/admin", "/dashboard", "/config", "/backup", "/storage"]):
                    collect("sensitive_route", "[~]", "Sensitive routes found", url + route)
                else:
                    log("[+] Found: " + url + route, report)
            elif response.status_code == 403:
                collect("forbidden_route", "[!]", "Forbidden routes (exist but blocked)", url + route)
            elif response.status_code == 302:
                collect("redirect_route", "[~]", "Redirecting routes", url + route)
        except Exception:
            pass
    flush_findings(report, ["sensitive_route", "forbidden_route", "redirect_route"])

def scan_auth(url, report):
    log("--- Auth Scan ---", report)
    auth_routes = ["/login", "/admin/login", "/user/login", "/auth/login", "/admin", "/register"]
    for route in auth_routes:
        try:
            response = requests.get(url + route, timeout=5, headers=HEADERS)
            if response.status_code == 200 and is_real_page(response):
                if any(word in response.text for word in ["password", "login", "email", "username"]):
                    collect("auth_page_exposed", "[~]", "Auth pages found", url + route)
            elif response.status_code == 403:
                collect("auth_forbidden", "[!]", "Forbidden auth routes (exist but blocked)", url + route)
        except Exception:
            pass
    flush_findings(report, ["auth_page_exposed", "auth_forbidden"])

def check_csrf(url, report):
    log("--- CSRF Check ---", report)
    try:
        r = requests.get(url, timeout=5, headers=HEADERS)
        has_token = (
            'name="csrf-token"' in r.text.lower() or
            'name="_token"' in r.text.lower() or
            "xsrf-token" in str(r.cookies).lower()
        )
        if has_token:
            log("[+] CSRF token present - protected", report)
        else:
            log("[!] CSRF token missing - target may be vulnerable to CSRF attacks", report, finding_key="csrf_missing")
    except Exception as e:
        log("[!] CSRF check failed: " + str(e), report)

def scan_sqli(url, report):
    log("--- SQLi Scan ---", report)
    sqli_payloads = ["'", "'--", "' OR '1'='1", "' OR 1=1--", "1 AND 1=1", "1 AND 1=2"]
    error_signatures = ["sql", "syntax", "mysql", "ora-", "pg_query", "sqlite", "unclosed quotation",
                        "quoted string not properly terminated", "you have an error in your sql",
                        "sqlexception", "jdbc", "ora-00", "microsoft ole db", "odbc",
                        "invalid query", "sql command", "database error", "db error",
                        "warning: mysql", "division by zero", "supplied argument is not"]
    time_payloads = ["1; WAITFOR DELAY '0:0:3'--", "1' AND SLEEP(3)--", "1) AND SLEEP(3)--"]
    test_routes = ["/search", "/login", "/product", "/item", "/user", "/index", "/filter", "/category",
                   "/search.jsp", "/login.jsp", "/product.jsp", "/item.jsp", "/user.jsp", "/index.jsp",
                   "/filter.jsp", "/category.jsp", "/search.aspx", "/login.aspx", "/default.aspx",
                   "/index.php", "/search.php", "/login.php"]
    get_params = ["id", "q", "search", "query", "user", "name", "page", "cat",
                  "query", "item", "productID", "uid", "username", "pass", "keyword", "term"]

    for route in test_routes:
        try:
            probe = requests.get(url + route, timeout=3, headers=HEADERS)
            if probe.status_code in [404, 410]:
                continue
        except:
            continue
        route_hit = False
        for param in get_params:
            if route_hit:
                break
            for payload in sqli_payloads:
                try:
                    r = requests.get(url + route + f"?{param}=" + payload, timeout=3, headers=HEADERS)
                    if any(e in r.text.lower() for e in error_signatures):
                        collect("sqli_detected", "[!]", "Possible SQLi (GET) endpoints", f"{url}{route}?{param}= [payload: {payload}]")
                        route_hit = True
                        break
                except:
                    pass

    post_routes = ["/login", "/search", "/register", "/contact", "/filter"]
    post_payloads = [
        {"username": "'", "password": "test"},
        {"username": "' OR '1'='1", "password": "' OR '1'='1"},
        {"username": "admin'--", "password": "x"},
        {"email": "'", "password": "test"},
        {"q": "' OR '1'='1"},
        {"search": "'--"},
    ]
    for route in post_routes:
        csrf_token = None
        try:
            get_r = requests.get(url + route, timeout=5, headers=HEADERS)
            match = re.search(r'name="_token"\s+value="([^"]+)"', get_r.text)
            if match:
                csrf_token = match.group(1)
        except:
            pass
        for payload_dict in post_payloads:
            try:
                data = payload_dict.copy()
                if csrf_token:
                    data["_token"] = csrf_token
                r = requests.post(url + route, data=data, timeout=3, headers=HEADERS, allow_redirects=True)
                if any(e in r.text.lower() for e in error_signatures):
                    collect("sqli_post_detected", "[!]", "Possible SQLi (POST) endpoints", f"{url}{route} [fields: {list(payload_dict.keys())}]")
                    break
            except:
                pass

    import time
    for route in ["/search", "/login", "/product"]:
        for payload in time_payloads:
            try:
                start = time.time()
                r = requests.get(url + route + "?id=" + payload, timeout=6, headers=HEADERS)
                elapsed = time.time() - start
                if elapsed >= 2.5:
                    collect("sqli_blind", "[!]", "Possible blind SQLi (time-based) endpoints", f"{url}{route} [delay: {elapsed:.1f}s]")
                    break
            except:
                pass

    flush_findings(report, ["sqli_detected", "sqli_post_detected", "sqli_blind"])

def scan_xss(url, report):
    log("--- XSS Scan ---", report)

    basic_payloads = [
        "<script>alert(1)</script>",
        "<img src=x onerror=alert(1)>",
        "<svg onload=alert(1)>",
        "<body onload=alert(1)>",
        "'\"><script>alert(1)</script>",
        "<iframe src=javascript:alert(1)>",
        "<details open ontoggle=alert(1)>",
        "<input autofocus onfocus=alert(1)>",
    ]
    bypass_payloads = [
        "<ScRiPt>alert(1)</ScRiPt>",
        "%3Cscript%3Ealert(1)%3C/script%3E",
        "<script>alert`1`</script>",
        "<img src=x onerror=alert`1`>",
        "javascript:alert(1)",
        "<a href=javascript:alert(1)>click</a>",
        "';alert(1)//",
        "\";alert(1)//",
        "</script><script>alert(1)</script>",
        "<svg/onload=alert(1)>",
    ]
    all_payloads = basic_payloads + bypass_payloads

    test_routes = ["/search", "/comment", "/feedback", "/post", "/user", "/index", "/blog", "/product", "/filter", "/q",
                   "/search.jsp", "/comment.jsp", "/feedback.jsp", "/post.jsp", "/index.jsp",
                   "/search.php", "/comment.php", "/feedback.php", "/search.aspx", "/default.aspx"]
    get_params = ["q", "search", "query", "s", "keyword", "term", "name", "message", "comment", "input",
                  "text", "data", "value", "id", "page", "query", "item", "productID", "uid", "keyword"]
    reflected_signatures = ["<script>", "onerror=", "onload=", "alert(", "alert`", "javascript:", "onfocus=", "ontoggle=", "onmouseover=", "</script>"]

    tested = set()

    # ── GET ──
    for route in test_routes:
        try:
            probe = requests.get(url + route, timeout=3, headers=HEADERS)
            if probe.status_code in [404, 410]:
                continue
        except:
            continue
        route_hit = False
        for param in get_params:
            if route_hit:
                break
            key = route + "|" + param
            if key in tested:
                continue
            for payload in all_payloads:
                try:
                    r = requests.get(url + route, params={param: payload}, timeout=3, headers=HEADERS)
                    ct = r.headers.get("Content-Type", "")
                    if "html" not in ct.lower() and "<html" not in r.text.lower():
                        continue
                    decoded = urllib.parse.unquote(r.text)
                    if any(sig in decoded.lower() for sig in reflected_signatures):
                        core = re.sub(r'[^a-z0-9]', '', payload.lower())
                        body_stripped = re.sub(r'[^a-z0-9]', '', decoded.lower())
                        if core[:10] in body_stripped:
                            collect("xss_get", "[!]", "Reflected XSS (GET) — vulnerable parameters", f"{url}{route}?{param}=")
                            tested.add(key)
                            route_hit = True
                            break
                except:
                    pass

    # ── POST ──
    post_routes = ["/search", "/comment", "/feedback", "/post", "/contact", "/register", "/profile", "/filter"]
    post_fields = ["q", "search", "comment", "message", "name", "username", "query"]

    for route in post_routes:
        try:
            probe = requests.get(url + route, timeout=3, headers=HEADERS)
            if probe.status_code in [404, 410]:
                continue
        except:
            continue
        csrf_token = None
        try:
            get_r = requests.get(url + route, timeout=5, headers=HEADERS)
            match = re.search(r'name="_token"\s+value="([^"]+)"', get_r.text)
            if match:
                csrf_token = match.group(1)
        except:
            pass
        for field in post_fields:
            key = f"POST|{route}|{field}"
            if key in tested:
                continue
            for payload in basic_payloads:
                try:
                    data = {field: payload}
                    if csrf_token:
                        data["_token"] = csrf_token
                    r = requests.post(url + route, data=data, timeout=3, headers=HEADERS, allow_redirects=True)
                    decoded = urllib.parse.unquote(r.text)
                    if any(sig in decoded.lower() for sig in reflected_signatures):
                        core = re.sub(r'[^a-z0-9]', '', payload.lower())
                        body_stripped = re.sub(r'[^a-z0-9]', '', decoded.lower())
                        if core[:10] in body_stripped:
                            collect("xss_post", "[!]", "Reflected XSS (POST) — vulnerable endpoints", f"{url}{route} [field: {field}]")
                            tested.add(key)
                            break
                except:
                    pass

    # ── Header-based ──
    header_payloads = ["<script>alert(1)</script>", "<img src=x onerror=alert(1)>"]
    for route in ["/", "/search", "/contact"]:
        for payload in header_payloads:
            try:
                injected = HEADERS.copy()
                injected["Referer"] = payload
                injected["User-Agent"] = payload
                r = requests.get(url + route, timeout=3, headers=injected)
                decoded = urllib.parse.unquote(r.text)
                if any(sig in decoded.lower() for sig in reflected_signatures):
                    collect("xss_header", "[!]", "Header-based XSS — Referer/User-Agent reflected", f"{url}{route}")
                    break
            except:
                pass

    flush_findings(report, ["xss_get", "xss_post", "xss_header"])
    if not any(grouped_findings.get(k, {}).get("items") for k in ["xss_get", "xss_post", "xss_header"]):
        log("[+] No reflected XSS detected in tested parameters", report)

def scan_idor(url, report):
    log("--- IDOR/API Scan ---", report)
    api_routes = ["/api/user/1", "/api/user/2", "/api/users", "/api/orders/1", "/api/profile", "/api/admin"]
    for route in api_routes:
        try:
            r = requests.get(url + route, timeout=5, headers=HEADERS)
            if r.status_code == 200 and is_real_page(r):
                collect("idor_api", "[!]", "Exposed API endpoints", url + route)
            elif r.status_code == 403:
                collect("idor_forbidden", "[~]", "Forbidden API endpoints (exist but blocked)", url + route)
        except:
            pass
    flush_findings(report, ["idor_api", "idor_forbidden"])

def scan_sensitive_files(url, report):
    log("--- Sensitive Files ---", report)
    env_keywords = ["APP_KEY", "DB_PASSWORD", "DB_HOST", "APP_ENV", "mysql", "password"]
    files = ["/.env", "/.git/config", "/config.php", "/database.php", "/wp-config.php", "/composer.json", "/composer.lock", "/storage/logs/laravel.log", "/phpinfo.php", "/.htaccess"]
    for file in files:
        try:
            r = requests.get(url + file, timeout=5, headers=HEADERS)
            if r.status_code == 200 and is_real_page(r) and len(r.text) > 50 and any(k in r.text for k in env_keywords):
                collect("sensitive_file", "[!!!]", "Sensitive files exposed", url + file)
            elif r.status_code == 403:
                collect("sensitive_file_restricted", "[~]", "Sensitive files restricted (exist but blocked)", url + file)
        except:
            pass
    flush_findings(report, ["sensitive_file", "sensitive_file_restricted"])

def check_cookie_security(url, report):
    log("--- Cookie Security ---", report)
    try:
        r = requests.get(url, timeout=5, headers=HEADERS)
        cookies = r.headers.get("Set-Cookie", "")
        if not cookies:
            log("[+] No cookies set on homepage", report)
            return
        if "httponly" not in cookies.lower():
            log("[!] Cookie missing HttpOnly flag - vulnerable to XSS cookie theft", report, finding_key="cookie_missing_httponly")
        else:
            log("[+] HttpOnly flag present", report)
        if "secure" not in cookies.lower():
            log("[!] Cookie missing Secure flag - cookie sent over HTTP", report, finding_key="cookie_missing_secure")
        else:
            log("[+] Secure flag present", report)
        if "samesite" not in cookies.lower():
            log("[~] Cookie missing SameSite flag - possible CSRF risk", report, finding_key="cookie_missing_samesite")
        else:
            log("[+] SameSite flag present", report)
    except Exception as e:
        log("[!] Cookie security check failed: " + str(e), report)

def check_rate_limiting(url, report):
    log("--- Rate Limiting Detection ---", report)
    try:
        codes = []
        for i in range(10):
            r = requests.get(url + "/login", timeout=5, headers=HEADERS)
            codes.append(r.status_code)
        if 429 in codes:
            log("[+] Rate limiting detected (429 Too Many Requests) - good protection", report)
        elif 403 in codes:
            log("[~] Possible rate limiting via 403 responses detected", report)
        else:
            log("[!] No rate limiting detected - login endpoint vulnerable to brute force", report, finding_key="no_rate_limiting")
    except Exception as e:
        log("[!] Rate limit check failed: " + str(e), report)

def detect_laravel_version(url, report):
    log("--- Laravel Version Detection ---", report)
    try:
        r = requests.get(url + "/composer.json", timeout=5, headers=HEADERS)
        if r.status_code == 200 and "laravel" in r.text.lower():
            log("[!!!] composer.json exposed - Laravel version visible to attackers", report, finding_key="sensitive_file")
            if '"laravel/framework"' in r.text:
                for line in r.text.split("\n"):
                    if "laravel/framework" in line:
                        log("[!!!] Laravel version found: " + line.strip(), report)
            return
    except:
        pass
    try:
        r = requests.get(url + "/composer.lock", timeout=5, headers=HEADERS)
        if r.status_code == 200 and "laravel" in r.text.lower():
            log("[!!!] composer.lock exposed - full dependency list visible", report, finding_key="sensitive_file")
            return
    except:
        pass
    try:
        r = requests.get(url, timeout=5, headers=HEADERS)
        powered = r.headers.get("X-Powered-By", "")
        if powered:
            log("[+] X-Powered-By: " + powered, report)
        generator = r.headers.get("X-Generator", "")
        if generator:
            log("[+] X-Generator: " + generator, report)
        if not powered and not generator:
            log("[+] Laravel version not detectable - good", report)
    except Exception as e:
        log("[!] Version detection failed: " + str(e), report)

def check_host_header_injection(url, report):
    log("--- Host Header Injection ---", report)
    try:
        fake_host = "evil.com"
        injected_headers = HEADERS.copy()
        injected_headers["Host"] = fake_host
        r = requests.get(url, timeout=5, headers=injected_headers)
        if fake_host in r.text:
            log("[!!!] Host header injection detected - password reset hijack possible", report, finding_key="host_header_injection")
        else:
            log("[+] No host header injection detected", report)
    except Exception as e:
        log("[!] Host header injection check failed: " + str(e), report)

def scan_laravel_specific(url, report):
    log("--- Laravel Specific ---", report)
    try:
        r = requests.get(url + "/non_existent_page_xyz", timeout=5, headers=HEADERS)
        if "laravel" in r.text.lower() or "whoops" in r.text.lower():
            log("[!!!] Laravel debug mode is ON - stack traces exposed", report, finding_key="debug_mode_on")
        elif "laravel" in str(r.headers).lower():
            log("[+] Laravel framework detected via headers", report)
        else:
            log("[+] Laravel debug mode appears OFF", report)
    except Exception as e:
        log("[!] Laravel check failed: " + str(e), report)
    try:
        r = requests.get(url + "/livewire/livewire.js", timeout=5, headers=HEADERS)
        if r.status_code == 200:
            log("[~] Livewire detected - check for exposed components", report)
    except:
        pass
    try:
        r = requests.get(url + "/telescope", timeout=5, headers=HEADERS)
        if r.status_code == 200 and is_real_page(r):
            log("[!!!] Laravel Telescope exposed - internal debug tool publicly accessible", report, finding_key="telescope_exposed")
    except:
        pass
    try:
        r = requests.get(url + "/horizon", timeout=5, headers=HEADERS)
        if r.status_code == 200 and is_real_page(r):
            log("[!!!] Laravel Horizon exposed - queue dashboard publicly accessible", report, finding_key="horizon_exposed")
    except:
        pass

def scan_subdomains(url, report):
    log("--- Subdomain Scan ---", report)
    from urllib.parse import urlparse
    parsed = urlparse(url)
    domain = parsed.netloc
    subdomains = ["admin", "api", "dev", "staging", "test", "mail", "ftp", "cpanel", "portal", "dashboard", "beta", "old", "backup"]
    for sub in subdomains:
        target = parsed.scheme + "://" + sub + "." + domain
        try:
            r = requests.get(target, timeout=5, headers=HEADERS)
            if r.status_code in [200, 301, 302, 403]:
                collect("subdomain_found", "[+]", "Subdomains found", f"{target} (Status: {r.status_code})")
        except:
            pass
    flush_findings(report, ["subdomain_found"])

def detect_wordpress(url, report):
    wp_indicators = ["/wp-login.php", "/wp-admin/", "/wp-content/", "/wp-includes/", "/xmlrpc.php"]
    detected = False
    for path in wp_indicators:
        try:
            r = requests.get(url + path, timeout=5, headers=HEADERS)
            if r.status_code in [200, 301, 302, 403]:
                detected = True
                break
        except:
            pass
    if not detected:
        try:
            r = requests.get(url, timeout=5, headers=HEADERS)
            if "wp-content" in r.text or "wp-includes" in r.text or "wordpress" in r.text.lower():
                detected = True
        except:
            pass
    return detected

def scan_wordpress(url, report):
    log("--- WordPress Specific Scan ---", report)
    try:
        r = requests.get(url + "/wp-login.php", timeout=5, headers=HEADERS)
        if r.status_code == 200:
            collect("wp_exposed", "[~]", "WordPress exposed pages/panels", url + "/wp-login.php")
    except:
        pass
    try:
        r = requests.get(url + "/wp-admin/", timeout=5, headers=HEADERS)
        if r.status_code in [200, 302]:
            collect("wp_exposed", "[~]", "WordPress exposed pages/panels", url + "/wp-admin/")
    except:
        pass
    try:
        r = requests.get(url + "/xmlrpc.php", timeout=5, headers=HEADERS)
        if r.status_code == 200 and "xml" in r.text.lower():
            log("[!] xmlrpc.php enabled - vulnerable to brute force and DDoS amplification", report, finding_key="auth_page_exposed")
    except:
        pass
    try:
        r = requests.get(url + "/?author=1", timeout=5, headers=HEADERS, allow_redirects=True)
        if r.status_code == 200 and "author" in r.url:
            log("[~] WordPress user enumeration possible via /?author=1", report, finding_key="sensitive_route")
    except:
        pass
    wp_config_variants = ["/wp-config.php", "/wp-config.php.bak", "/wp-config.php.old", "/wp-config.bak", "/wp-config~"]
    for path in wp_config_variants:
        try:
            r = requests.get(url + path, timeout=5, headers=HEADERS)
            if r.status_code == 200 and any(k in r.text for k in ["DB_PASSWORD", "DB_NAME", "DB_USER", "table_prefix"]):
                collect("wp_sensitive", "[!!!]", "WordPress sensitive files exposed", url + path)
        except:
            pass
    try:
        r = requests.get(url + "/wp-content/debug.log", timeout=5, headers=HEADERS)
        if r.status_code == 200 and len(r.text) > 100:
            collect("wp_sensitive", "[!!!]", "WordPress sensitive files exposed", url + "/wp-content/debug.log")
    except:
        pass
    for path in ["/readme.html", "/license.txt"]:
        try:
            r = requests.get(url + path, timeout=5, headers=HEADERS)
            if r.status_code == 200:
                collect("wp_version_leak", "[~]", "WordPress version info exposed", url + path)
                break
        except:
            pass
    try:
        r = requests.get(url + "/wp-json/wp/v2/users", timeout=5, headers=HEADERS)
        if r.status_code == 200 and "[" in r.text:
            log("[!] WordPress REST API exposes user list: " + url + "/wp-json/wp/v2/users", report, finding_key="idor_api")
    except:
        pass
    try:
        r = requests.get(url + "/wp-content/uploads/", timeout=5, headers=HEADERS)
        if r.status_code == 200 and "index of" in r.text.lower():
            log("[!] WordPress uploads directory listing enabled", report, finding_key="sensitive_file")
    except:
        pass
    common_plugins = ["contact-form-7", "woocommerce", "wordfence", "elementor", "yoast-seo", "akismet"]
    found_plugins = []
    for plugin in common_plugins:
        try:
            r = requests.get(url + "/wp-content/plugins/" + plugin + "/readme.txt", timeout=5, headers=HEADERS)
            if r.status_code == 200:
                found_plugins.append(plugin)
        except:
            pass
    if found_plugins:
        collect("wp_plugins", "[~]", "WordPress plugins detected", ", ".join(found_plugins))
    try:
        r = requests.get(url, timeout=5, headers=HEADERS)
        themes = re.findall(r'/wp-content/themes/([^/]+)/', r.text)
        themes = list(set(themes))
        if themes:
            collect("wp_themes", "[~]", "WordPress themes detected", ", ".join(themes))
    except:
        pass
    flush_findings(report, ["wp_exposed", "wp_sensitive", "wp_version_leak", "wp_plugins", "wp_themes"])
    log("[+] WordPress scan complete", report)

def detect_nodejs(url, report):
    indicators = False
    try:
        r = requests.get(url, timeout=5, headers=HEADERS)
        server = r.headers.get("X-Powered-By", "")
        if "express" in server.lower() or "node" in server.lower():
            indicators = True
    except:
        pass
    if not indicators:
        try:
            r = requests.get(url + "/package.json", timeout=5, headers=HEADERS)
            if r.status_code == 200 and "dependencies" in r.text.lower():
                indicators = True
        except:
            pass
    return indicators

def scan_nodejs(url, report):
    log("--- Node/Express Specific Scan ---", report)

    # ── package.json exposed ──
    try:
        r = requests.get(url + "/package.json", timeout=5, headers=HEADERS)
        if r.status_code == 200 and "dependencies" in r.text.lower():
            collect("node_sensitive", "[!!!]", "Node.js sensitive files exposed", url + "/package.json")
    except:
        pass

    # ── .env exposed ──
    try:
        r = requests.get(url + "/.env", timeout=5, headers=HEADERS)
        if r.status_code == 200 and any(k in r.text for k in ["SECRET", "DB_", "API_KEY", "TOKEN", "PASSWORD"]):
            collect("node_sensitive", "[!!!]", "Node.js sensitive files exposed", url + "/.env")
    except:
        pass

    # ── node_modules exposed ──
    try:
        r = requests.get(url + "/node_modules/", timeout=5, headers=HEADERS)
        if r.status_code == 200 and "index of" in r.text.lower():
            collect("node_sensitive", "[!!!]", "Node.js sensitive files exposed", url + "/node_modules/ (directory listing enabled)")
    except:
        pass

    # ── Common debug/admin routes ──
    node_routes = ["/api-docs", "/swagger", "/graphql", "/playground", "/__health", "/health", "/status", "/metrics", "/debug", "/console"]
    for route in node_routes:
        try:
            r = requests.get(url + route, timeout=5, headers=HEADERS)
            if r.status_code == 200 and is_real_page(r):
                collect("node_exposed_routes", "[!]", "Node.js exposed debug/API routes", url + route)
        except:
            pass

    # ── GraphQL introspection ──
    try:
        gql_payload = '{"query":"{__schema{types{name}}}"}'
        r = requests.post(url + "/graphql", data=gql_payload,
            headers={**HEADERS, "Content-Type": "application/json"}, timeout=5)
        if r.status_code == 200 and "__schema" in r.text:
            collect("node_exposed_routes", "[!]", "Node.js exposed debug/API routes", url + "/graphql (introspection enabled)")
    except:
        pass

    # ── Stack trace / error leak ──
    try:
        r = requests.get(url + "/non_existent_xyz_123", timeout=5, headers=HEADERS)
        if any(sig in r.text.lower() for sig in ["express", "cannot get", "stack trace", "at object.", "node_modules"]):
            log("[!] Node.js stack trace or error details exposed on 404", report, finding_key="debug_mode_on")
    except:
        pass

    # ── JWT in headers/cookies ──
    try:
        r = requests.get(url, timeout=5, headers=HEADERS)
        cookies = r.headers.get("Set-Cookie", "")
        auth = r.headers.get("Authorization", "")
        if "jwt" in cookies.lower() or "token" in cookies.lower():
            log("[~] JWT/token found in cookies - verify HttpOnly and Secure flags", report, finding_key="cookie_missing_httponly")
        if auth.startswith("Bearer "):
            log("[~] Bearer token exposed in response headers", report, finding_key="cookie_missing_httponly")
    except:
        pass

    # ── CORS misconfiguration ──
    try:
        cors_headers = HEADERS.copy()
        cors_headers["Origin"] = "https://evil.com"
        r = requests.get(url + "/api", timeout=5, headers=cors_headers)
        acao = r.headers.get("Access-Control-Allow-Origin", "")
        acac = r.headers.get("Access-Control-Allow-Credentials", "")
        if acao == "*":
            log("[~] CORS wildcard (*) detected - API accessible from any origin", report, finding_key="csrf_missing")
        elif "evil.com" in acao and acac.lower() == "true":
            log("[!] CORS misconfiguration - reflects arbitrary origin with credentials allowed", report, finding_key="csrf_missing")
    except:
        pass

    flush_findings(report, ["node_sensitive", "node_exposed_routes"])
    log("[+] Node/Express scan complete", report)

def detect_django(url, report):
    detected = False
    try:
        r = requests.get(url, timeout=5, headers=HEADERS)
        if "csrftoken" in str(r.cookies).lower():
            detected = True
        if "django" in r.headers.get("X-Powered-By", "").lower():
            detected = True
    except:
        pass
    if not detected:
        try:
            r = requests.get(url + "/admin/", timeout=5, headers=HEADERS)
            if r.status_code == 200 and "django" in r.text.lower():
                detected = True
        except:
            pass
    if not detected:
        try:
            r = requests.get(url + "/non_existent_xyz", timeout=5, headers=HEADERS)
            if "django" in r.text.lower() or "traceback" in r.text.lower():
                detected = True
        except:
            pass
    return detected

def scan_django(url, report):
    log("--- Django Specific Scan ---", report)

    # ── Django admin exposed ──
    try:
        r = requests.get(url + "/admin/", timeout=5, headers=HEADERS)
        if r.status_code == 200 and is_real_page(r):
            collect("django_exposed", "[!]", "Django exposed admin/pages", url + "/admin/")
        elif r.status_code == 302:
            collect("django_exposed", "[~]", "Django exposed admin/pages", url + "/admin/ (redirects - exists)")
    except:
        pass

    # ── Debug mode ON ──
    try:
        r = requests.get(url + "/non_existent_xyz_123", timeout=5, headers=HEADERS)
        if "traceback" in r.text.lower() or "django" in r.text.lower() and "exception" in r.text.lower():
            log("[!!!] Django DEBUG mode is ON - full stack traces exposed", report, finding_key="debug_mode_on")
        else:
            log("[+] Django DEBUG mode appears OFF", report)
    except:
        pass

    # ── Sensitive files ──
    django_files = ["/requirements.txt", "/settings.py", "/config/settings.py", "/.env", "/manage.py", "/db.sqlite3"]
    for path in django_files:
        try:
            r = requests.get(url + path, timeout=5, headers=HEADERS)
            if r.status_code == 200 and len(r.text) > 50:
                collect("django_sensitive", "[!!!]", "Django sensitive files exposed", url + path)
        except:
            pass

    # ── Static/media directory listing ──
    for path in ["/static/", "/media/"]:
        try:
            r = requests.get(url + path, timeout=5, headers=HEADERS)
            if r.status_code == 200 and "index of" in r.text.lower():
                collect("django_sensitive", "[!!!]", "Django sensitive files exposed", url + path + " (directory listing enabled)")
        except:
            pass

    # ── REST framework browsable API ──
    api_paths = ["/api/", "/api/v1/", "/api/v2/", "/rest/"]
    for path in api_paths:
        try:
            r = requests.get(url + path, timeout=5, headers=HEADERS)
            if r.status_code == 200 and "django rest framework" in r.text.lower():
                collect("django_exposed", "[!]", "Django exposed admin/pages", url + path + " (browsable REST API)")
        except:
            pass

    # ── CSRF cookie check ──
    try:
        r = requests.get(url, timeout=5, headers=HEADERS)
        if "csrftoken" in str(r.cookies).lower():
            log("[+] Django CSRF cookie present", report)
        else:
            log("[~] Django CSRF cookie not detected on homepage", report, finding_key="csrf_missing")
    except:
        pass

    # ── Secret key leak in error pages ──
    try:
        r = requests.get(url + "/non_existent_xyz_123", timeout=5, headers=HEADERS)
        if "secret_key" in r.text.lower() or "secret key" in r.text.lower():
            log("[!!!] Django SECRET_KEY potentially leaked in error page", report, finding_key="sensitive_file")
    except:
        pass

    # ── Allowed hosts misconfiguration ──
    try:
        bad_host_headers = HEADERS.copy()
        bad_host_headers["Host"] = "evil.com"
        r = requests.get(url, timeout=5, headers=bad_host_headers)
        if r.status_code == 200:
            log("[!] Django ALLOWED_HOSTS may be misconfigured - accepts arbitrary Host headers", report, finding_key="host_header_injection")
    except:
        pass

    # ── Django version leak ──
    try:
        r = requests.get(url + "/non_existent_xyz_123", timeout=5, headers=HEADERS)
        match = re.search(r'django[/ ]([\d.]+)', r.text.lower())
        if match:
            log(f"[~] Django version detected: {match.group(1)} - check for known CVEs", report, finding_key="sensitive_route")
    except:
        pass

    flush_findings(report, ["django_exposed", "django_sensitive"])
    log("[+] Django scan complete", report)

def ai_analysis(url, findings_text):
    log("--- Security Analysis ---", report)
    recommendations = []
    risk = "LOW"
    if "CSRF token missing" in findings_text:
        risk = "HIGH"
        recommendations.append("URGENT: Add CSRF tokens to all forms to prevent cross-site request forgery attacks")
    if "Missing security header" in findings_text:
        risk = "HIGH"
        recommendations.append("Add missing HTTP security headers (X-Frame-Options, CSP, HSTS, X-Content-Type-Options)")
    if "debug mode is ON" in findings_text:
        risk = "CRITICAL"
        recommendations.append("CRITICAL: Disable Laravel debug mode in production immediately")
    if "composer.json exposed" in findings_text:
        risk = "CRITICAL"
        recommendations.append("CRITICAL: Block public access to composer.json and composer.lock files")
    if "Telescope exposed" in findings_text:
        risk = "CRITICAL"
        recommendations.append("CRITICAL: Restrict Laravel Telescope access to authenticated admin users only")
    if "Sensitive routes found" in findings_text:
        recommendations.append("Restrict /admin access by IP whitelist and enable two-factor authentication")
    if "Auth pages found" in findings_text:
        recommendations.append("Implement rate limiting and account lockout on login pages to prevent brute force")
    if "Host header injection" in findings_text:
        recommendations.append("Validate and whitelist allowed Host headers to prevent account takeover")
    if "Cookie missing HttpOnly" in findings_text or "Cookie missing Secure" in findings_text:
        recommendations.append("Set HttpOnly, Secure and SameSite flags on all session cookies")
    if "No rate limiting detected" in findings_text:
        recommendations.append("Implement rate limiting on login endpoints - block IPs after 5 failed attempts")
    if "Subdomains found" in findings_text:
        recommendations.append("Audit all discovered subdomains - dev/staging environments often have weaker security")
    if "Sensitive files exposed" in findings_text:
        risk = "CRITICAL"
        recommendations.append("CRITICAL: Immediately remove or block access to exposed sensitive files")
    if "Reflected XSS" in findings_text or "Header-based XSS" in findings_text:
        if risk not in ["CRITICAL"]:
            risk = "HIGH"
        recommendations.append("URGENT: Sanitize and encode all user-supplied input before rendering in HTML responses")
    if "Possible SQLi" in findings_text:
        if risk not in ["CRITICAL"]:
            risk = "HIGH"
        recommendations.append("URGENT: Use parameterized queries / prepared statements to prevent SQL injection")
    if "Node.js sensitive files exposed" in findings_text:
        risk = "CRITICAL"
        recommendations.append("CRITICAL: Remove package.json, .env and node_modules from public web root")
    if "Node.js exposed debug/API routes" in findings_text:
        if risk not in ["CRITICAL"]:
            risk = "HIGH"
        recommendations.append("Disable GraphQL introspection, swagger UI, and debug endpoints in production")
    if "CORS wildcard" in findings_text or "CORS misconfiguration" in findings_text:
        if risk not in ["CRITICAL"]:
            risk = "HIGH"
        recommendations.append("Restrict CORS to trusted origins only — never use wildcard with credentials")
    if "Django sensitive files exposed" in findings_text:
        risk = "CRITICAL"
        recommendations.append("CRITICAL: Remove requirements.txt, settings.py and db.sqlite3 from public web root")
    if "Django DEBUG mode is ON" in findings_text:
        risk = "CRITICAL"
        recommendations.append("CRITICAL: Set DEBUG=False and configure ALLOWED_HOSTS in Django production settings")
    if "Django exposed admin" in findings_text or "browsable REST API" in findings_text:
        if risk not in ["CRITICAL"]:
            risk = "HIGH"
        recommendations.append("Restrict Django admin to internal IPs and disable browsable REST API in production")
    log(f"Overall Risk Level: {risk}", report)
    log("", report)
    log("Recommendations:", report)
    if recommendations:
        for i, rec in enumerate(recommendations, 1):
            log(f"  {i}. {rec}", report)
    else:
        log("No major issues found. Continue regular security audits.", report)

def main():
    global report
    report = open("report.txt", "w")
    target_input = input()
    TARGET = target_input.rstrip('/')
    log("Target: " + TARGET, report)
    log("Date: " + str(datetime.datetime.now()), report)
    log("Target set: " + TARGET, report)
    progress("Checking connectivity")
    if not check_connection(TARGET, report):
        log("[!!!] Scan aborted — target is unreachable or does not exist", report)
        log("--- Scan Complete ---", report)
        log("Total findings: 0", report)
        report.close()
        return
    progress("Running recon")
    recon(TARGET, report)
    progress("Scanning routes")
    scan_routes(TARGET, report)
    progress("Scanning auth pages")
    scan_auth(TARGET, report)
    progress("Checking CSRF")
    check_csrf(TARGET, report)
    progress("Testing SQLi")
    scan_sqli(TARGET, report)
    progress("Testing XSS")
    scan_xss(TARGET, report)
    progress("Scanning IDOR/API")
    scan_idor(TARGET, report)
    progress("Checking sensitive files")
    scan_sensitive_files(TARGET, report)
    progress("Checking cookie security")
    check_cookie_security(TARGET, report)
    progress("Checking rate limiting")
    check_rate_limiting(TARGET, report)
    progress("Detecting Laravel version")
    detect_laravel_version(TARGET, report)
    progress("Checking host header injection")
    check_host_header_injection(TARGET, report)
    progress("Checking framework specific vulnerabilities")
    is_wordpress = detect_wordpress(TARGET, report)
    is_nodejs = detect_nodejs(TARGET, report)
    is_django = detect_django(TARGET, report)
    if is_wordpress:
        log("[+] WordPress detected — running WordPress scan", report)
        scan_wordpress(TARGET, report)
    elif is_nodejs:
        log("[+] Node/Express detected — running Node.js scan", report)
        scan_nodejs(TARGET, report)
    elif is_django:
        log("[+] Django detected — running Django scan", report)
        scan_django(TARGET, report)
    else:
        log("[+] Laravel assumed — running Laravel scan", report)
        scan_laravel_specific(TARGET, report)
    progress("Scanning subdomains")
    scan_subdomains(TARGET, report)
    progress("Running AI analysis")
    report.flush()
    with open("report.txt", "r") as f:
        findings_text = f.read()
    ai_analysis(TARGET, findings_text)
    log("--- Scan Complete ---", report)
    log("Total findings: " + str(findings[0]), report)
    report.close()

if __name__ == "__main__":
    main()