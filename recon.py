import requests


def run_recon(url):
    url = url.rstrip("/")
    headers = {"User-Agent": "Mozilla/5.0"}

    # Check for Laravel session cookie
    try:
        r = requests.get(url, headers=headers, timeout=5)
        if "laravel_session" in r.headers.get("Set-Cookie", ""):
            print("[HIGH] Laravel detected")
    except Exception:
        pass

    # Check for exposed .env file
    try:
        r = requests.get(f"{url}/.env", headers=headers, timeout=5)
        if r.status_code == 200 and "APP_" in r.text:
            print("[HIGH] Exposed .env")
    except Exception:
        pass

    # Check for Laravel Telescope dashboard
    try:
        r = requests.get(f"{url}/telescope", headers=headers, timeout=5)
        if r.status_code == 200:
            print("[MEDIUM] Telescope exposed")
    except Exception:
        pass

    # Check for exposed storage directory
    try:
        r = requests.get(f"{url}/storage", headers=headers, timeout=5)
        if r.status_code in [200, 403]:
            print("[LOW] Storage accessible")
    except Exception:
        pass

    print("[*] Recon complete")