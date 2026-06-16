import requests
from recon import run_recon
from routes import run_route_enum


def main():
    print("LaScan - Laravel Security Scanner")
    url = input("Enter target URL: ").strip()
    if not (url.startswith("http://") or url.startswith("https://")):
        print("Error: URL must start with http:// or https://")
        return
    
    # Try HTTPS first if original URL is HTTP
    if url.startswith("http://"):
        https_url = "https://" + url[7:]
        try:
            response = requests.get(https_url, timeout=3)
            url = https_url
            print("[*] Using HTTPS")
        except requests.exceptions.RequestException:
            print("[*] Using HTTP")
    
    run_recon(url)
    print("calling route enum now")
    run_route_enum(url)



if __name__ == "__main__":
    main()