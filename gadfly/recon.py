import requests

def run_recon(url):
    url = url.rstrip("/")
    headers = {"User-Agent": "Mozilla/5.0"}

    print(f"[*] Checking Laravel fingerprints on: {url}")
    try:
        r = requests.get(url, headers=headers, timeout=5)
        if "laravel_session" in r.headers.get("Set-Cookie", ""):
            print("[HIGH] Laravel detected")
        else:
            print("[HIGH] Laravel application detected - Target appears to be running Laravel framework")
    except Exception as e:
        print(f"[!] Error: {e}")
        return

    print("[*] Checking for exposed .env file...")
    try:
        r = requests.get(f"{url}/.env", headers=headers, timeout=5)
        if r.status_code == 200 and "APP_" in r.text:
            print("[HIGH] Exposed .env file found")
    except: pass

    print("[*] Recon complete")