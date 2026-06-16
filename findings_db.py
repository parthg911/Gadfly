FINDINGS = {
    "missing_x_frame_options": {
        "title": "Missing X-Frame-Options Header",
        "description": "The X-Frame-Options header is not set. This allows the page to be embedded in iframes on external sites, enabling clickjacking attacks where users are tricked into clicking hidden elements.",
        "location": "HTTP Response Headers",
        "remediation": "Add 'X-Frame-Options: DENY' or 'SAMEORIGIN' to your Laravel middleware or web server configuration.",
        "reference": "https://owasp.org/www-project-secure-headers/#x-frame-options"
    },
    "missing_x_content_type_options": {
        "title": "Missing X-Content-Type-Options Header",
        "description": "The X-Content-Type-Options header is absent. Browsers may attempt to MIME-sniff the content type, potentially executing malicious content as a different type.",
        "location": "HTTP Response Headers",
        "remediation": "Add 'X-Content-Type-Options: nosniff' to your Laravel middleware or web server configuration.",
        "reference": "https://owasp.org/www-project-secure-headers/#x-content-type-options"
    },
    "missing_csp": {
        "title": "Missing Content-Security-Policy Header",
        "description": "No Content-Security-Policy header was detected. Without CSP, the browser has no restrictions on loading external resources, significantly increasing XSS attack surface.",
        "location": "HTTP Response Headers",
        "remediation": "Define a strict CSP policy in Laravel middleware. Start with 'Content-Security-Policy: default-src self' and expand as needed.",
        "reference": "https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP"
    },
    "missing_hsts": {
        "title": "Missing Strict-Transport-Security Header",
        "description": "HSTS header is not present. Without it, browsers may connect over insecure HTTP even when HTTPS is available, exposing users to downgrade and man-in-the-middle attacks.",
        "location": "HTTP Response Headers",
        "remediation": "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' to force HTTPS connections.",
        "reference": "https://owasp.org/www-project-secure-headers/#http-strict-transport-security"
    },
    "missing_xss_protection": {
        "title": "Missing X-XSS-Protection Header",
        "description": "The X-XSS-Protection header is not configured. While modern browsers have deprecated this in favor of CSP, its absence on older browsers can allow reflected XSS attacks.",
        "location": "HTTP Response Headers",
        "remediation": "Add 'X-XSS-Protection: 1; mode=block' as a defense-in-depth measure alongside a proper CSP policy.",
        "reference": "https://owasp.org/www-project-secure-headers/#x-xss-protection"
    },
    "csrf_missing": {
        "title": "CSRF Token Missing",
        "description": "No CSRF token was detected on the page. This makes forms vulnerable to Cross-Site Request Forgery attacks where an attacker can trick authenticated users into submitting malicious requests.",
        "location": "Page Forms / HTTP Response Body",
        "remediation": "Ensure Laravel's CSRF middleware is active. Add @csrf to all Blade forms and verify VerifyCsrfToken middleware is not disabled.",
        "reference": "https://laravel.com/docs/csrf"
    },
    "sensitive_route": {
        "title": "Sensitive Route Publicly Accessible",
        "description": "An administrative or sensitive route is accessible without IP restriction. This exposes the attack surface for brute force, credential stuffing, and unauthorized access attempts.",
        "location": "Application Routing",
        "remediation": "Restrict access to /admin and similar routes by IP whitelist using middleware, implement 2FA, and consider moving to a non-standard URL.",
        "reference": "https://owasp.org/www-community/attacks/Forced_browsing"
    },
    "auth_page_exposed": {
        "title": "Authentication Page Exposed",
        "description": "A login or authentication page is publicly discoverable. Combined with no rate limiting, this enables automated credential stuffing and brute force attacks.",
        "location": "Application Authentication Layer",
        "remediation": "Implement rate limiting on login endpoints, add CAPTCHA, enforce account lockout after failed attempts, and consider IP-based restrictions.",
        "reference": "https://owasp.org/www-community/controls/Blocking_Brute_Force_Attacks"
    },
    "sqli_detected": {
        "title": "Possible SQL Injection",
        "description": "SQL error signatures were detected in the response when injection payloads were submitted. This may indicate unsanitized user input being passed directly to database queries.",
        "location": "Application Input Handling / Database Layer",
        "remediation": "Use Laravel's Eloquent ORM or prepared statements. Never concatenate user input directly into SQL queries. Implement input validation and error handling.",
        "reference": "https://owasp.org/www-community/attacks/SQL_Injection"
    },
    "xss_detected": {
        "title": "Possible Cross-Site Scripting (XSS)",
        "description": "Injected script payload was reflected in the server response without sanitization. This allows attackers to execute arbitrary JavaScript in victims' browsers, enabling session hijacking and data theft.",
        "location": "Application Output Rendering",
        "remediation": "Use Laravel's Blade {{ }} syntax which auto-escapes output. Validate and sanitize all user inputs. Implement a strict Content-Security-Policy.",
        "reference": "https://owasp.org/www-community/attacks/xss/"
    },
    "idor_api": {
        "title": "Exposed API Endpoint",
        "description": "An API endpoint returned a 200 response without authentication. This may expose sensitive user data or allow unauthorized actions through Insecure Direct Object Reference (IDOR) attacks.",
        "location": "API Layer / Application Routes",
        "remediation": "Implement authentication middleware on all API routes. Use Laravel Sanctum or Passport for API authentication. Validate object ownership before returning data.",
        "reference": "https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/"
    },
    "sensitive_file": {
        "title": "Sensitive File Exposed",
        "description": "A sensitive configuration file is publicly accessible. This can expose database credentials, API keys, application secrets, and full environment configuration to attackers.",
        "location": "Web Server / Application File System",
        "remediation": "Move sensitive files outside the web root. Configure web server to deny access to .env, .git, and config files. Review Laravel storage and public directory configuration.",
        "reference": "https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/"
    },
    "debug_mode_on": {
        "title": "Laravel Debug Mode Enabled in Production",
        "description": "Laravel's APP_DEBUG is set to true in production. This exposes full stack traces, file paths, database queries, environment variables, and application internals on every error page.",
        "location": ".env Configuration / Application Error Handler",
        "remediation": "Set APP_DEBUG=false and APP_ENV=production in your .env file. Never deploy with debug mode enabled. Use proper logging to storage/logs instead.",
        "reference": "https://laravel.com/docs/configuration#determining-the-current-environment"
    },
    "telescope_exposed": {
        "title": "Laravel Telescope Exposed",
        "description": "Laravel Telescope debug dashboard is publicly accessible. It reveals all requests, queries, jobs, exceptions, and application internals — a critical information disclosure vulnerability.",
        "location": "/telescope route",
        "remediation": "Restrict Telescope access to local environment only or authenticated admin users. Use the gate in TelescopeServiceProvider to control access.",
        "reference": "https://laravel.com/docs/telescope#dashboard-authorization"
    },
    "horizon_exposed": {
        "title": "Laravel Horizon Exposed",
        "description": "Laravel Horizon queue dashboard is publicly accessible. It exposes job processing details, queue configuration, and can allow unauthorized manipulation of background jobs.",
        "location": "/horizon route",
        "remediation": "Configure Horizon's gate in HorizonServiceProvider to restrict access to authenticated administrators only.",
        "reference": "https://laravel.com/docs/horizon#dashboard-authorization"
    },
    "host_header_injection": {
        "title": "Host Header Injection",
        "description": "The application reflects the Host header value in responses. This can be exploited in password reset flows to redirect reset links to an attacker-controlled domain, leading to account takeover.",
        "location": "HTTP Request Handling / Password Reset Flow",
        "remediation": "Validate and whitelist allowed Host header values. Configure APP_URL in Laravel .env. Use request()->getSchemeAndHttpHost() carefully with validation.",
        "reference": "https://portswigger.net/web-security/host-header"
    },
    "no_rate_limiting": {
        "title": "No Rate Limiting Detected",
        "description": "The login endpoint does not implement rate limiting. Attackers can make unlimited authentication attempts, enabling automated brute force and credential stuffing attacks.",
        "location": "Authentication Endpoints",
        "remediation": "Use Laravel's built-in rate limiting middleware. Apply throttle:5,1 to login routes. Consider implementing progressive delays and IP-based blocking.",
        "reference": "https://laravel.com/docs/routing#rate-limiting"
    },
    "cookie_missing_httponly": {
        "title": "Cookie Missing HttpOnly Flag",
        "description": "Session cookies are set without the HttpOnly flag. This allows JavaScript to read cookie values, enabling session theft through XSS attacks.",
        "location": "HTTP Response Set-Cookie Header",
        "remediation": "Set 'http_only' to true in Laravel's config/session.php. This prevents JavaScript access to session cookies.",
        "reference": "https://owasp.org/www-community/HttpOnly"
    },
    "cookie_missing_secure": {
        "title": "Cookie Missing Secure Flag",
        "description": "Session cookies are transmitted without the Secure flag. This allows cookies to be sent over unencrypted HTTP connections, exposing them to interception.",
        "location": "HTTP Response Set-Cookie Header",
        "remediation": "Set 'secure' to true in Laravel's config/session.php. Ensure the application runs over HTTPS in production.",
        "reference": "https://owasp.org/www-community/controls/SecureCookieAttribute"
    },
    "cookie_missing_samesite": {
        "title": "Cookie Missing SameSite Flag",
        "description": "Session cookies lack the SameSite attribute. This can contribute to CSRF vulnerabilities by allowing cookies to be sent with cross-site requests.",
        "location": "HTTP Response Set-Cookie Header",
        "remediation": "Set 'same_site' to 'lax' or 'strict' in Laravel's config/session.php.",
        "reference": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie/SameSite"
    },
    "wordpress_user_enum": {
        "title": "WordPress User Enumeration",
        "description": "WordPress user enumeration is possible via the /?author= parameter. Attackers can iterate through author IDs to discover valid usernames, which can then be used in brute force attacks.",
        "location": "/?author=1 — WordPress Author Archive",
        "remediation": "Install a security plugin to block author enumeration. Add 'RedirectMatch 403 ^/?author=([0-9]*)' in .htaccess or disable it via functions.php.",
        "reference": "https://wpscan.com/vulnerability/user-enumeration"
    },
    "wordpress_exposed": {
        "title": "WordPress Component Exposed",
        "description": "A WordPress-specific sensitive route, file, or panel is publicly accessible. This reveals application internals and increases the attack surface significantly.",
        "location": "WordPress Application Layer",
        "remediation": "Restrict access to WordPress admin, disable directory listing, and remove or protect exposed WordPress files and endpoints.",
        "reference": "https://wordpress.org/documentation/article/hardening-wordpress/"
    },
    "laravel_version_exposed": {
        "title": "Laravel Version Exposed via composer.json",
        "description": "The composer.json file is publicly accessible, revealing the exact Laravel framework version. Attackers can cross-reference this with known CVEs to target specific vulnerabilities.",
        "location": "/composer.json — Web Root",
        "remediation": "Move composer.json outside the public web root or configure your web server to deny access to it. Never expose dependency files publicly.",
        "reference": "https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/"
    },
    "subdomain_found": {
        "title": "Subdomain Discovered",
        "description": "An active subdomain was discovered. Development, staging, and admin subdomains often have weaker security controls than production environments.",
        "location": "DNS / Subdomain Enumeration",
        "remediation": "Audit all discovered subdomains. Ensure dev/staging environments are not publicly accessible. Apply the same security controls as production.",
        "reference": "https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/01-Information_Gathering/02-Fingerprint_Web_Server.html"
    },
}

def get_finding(key):
    return FINDINGS.get(key, None)

def format_finding(key, severity="HIGH"):
    f = get_finding(key)
    if not f:
        return ""
    lines = [
        f"  Description  : {f['description']}",
        f"  Location     : {f['location']}",
        f"  Remediation  : {f['remediation']}",
        f"  Reference    : {f['reference']}",
    ]
    return "\n".join(lines)