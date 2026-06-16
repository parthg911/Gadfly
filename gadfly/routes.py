import requests

def run_route_enum(url):
    url = url.rstrip("/")
    headers = {"User-Agent": "Mozilla/5.0"}
    paths = ["/login","/register","/admin","/admin/login","/dashboard","/api","/horizon","/nova"]

    for path in paths:
        try:
            r = requests.get(f"{url}{path}", headers=headers, timeout=5, allow_redirects=False)
            print(f"[DEBUG] {path} -> {r.status_code}")
            if r.status_code == 200:
                print(f"[FOUND] {url}{path}")
            elif r.status_code in [301, 302]:
                print(f"[REDIRECT] {url}{path}")
            elif r.status_code == 403:
                print(f"[FORBIDDEN] {url}{path}")
        except Exception as e:
            print(f"[ERROR] {path} -> {e}")