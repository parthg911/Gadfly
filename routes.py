import requests


def run_route_enum(url):
    url = url.rstrip("/")
    headers = {"User-Agent": "Mozilla/5.0"}
    paths = [
        "/login",
        "/register",
        "/logout",
        "/admin",
        "/admin/login",
        "/dashboard",
        "/api",
        "/api/v1",
        "/api/user",
        "/horizon",
        "/nova",
        "/telescope",
    ]

    for path in paths:
        try:
            r = requests.get(f"{url}{path}", headers=headers, timeout=5, allow_redirects=False)
            status = r.status_code
            print(f"[DEBUG] {path} -> {status}")
            if status == 200:
                print(f"[FOUND] {url}{path}")
            elif status == 302:
                print(f"[REDIRECT] {url}{path}")
            elif status == 403:
                print(f"[FORBIDDEN] {url}{path}")
        except Exception:
            pass