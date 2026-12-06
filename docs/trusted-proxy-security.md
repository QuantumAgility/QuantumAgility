# Trusted proxy security (v0.18.2 Commit 4)

The HTTPS overlay assigns Caddy 10.250.11.2 and web 10.250.11.3 on the dedicated frontend. Django requires an explicit trusted proxy IP list in HTTPS mode. Middleware runs before SecurityMiddleware, strips incoming forwarding metadata, and restores only a single valid client IP and exact https scheme from a trusted peer. Caddy overwrites client IP with its socket peer and sets the HTTPS scheme. Axes, audit and session metadata share the same client IP function.

The trust boundary is the dedicated frontend network and Docker host administration, not cryptographic proxy authentication. Do not attach untrusted containers to frontend; host root and Docker administrators can impersonate the proxy. Backend direct HTTP cannot gain HTTPS status through forged forwarding headers. No upstream CDN or multi-hop proxy is supported by this configuration. Custom deployments must configure exact proxy IPs and maintain isolation.

Disposable Caddy/Gunicorn/PostgreSQL integration passed ten checks, including CA validation, spoof overwrite, CSRF, cookies, redirect, session metadata, audit/Axes and topology. A test-only WSGI endpoint exercises real middleware and authentication, not the production OTP UI. Axes attempts are grouped by the verified IP; this does not independently prove every lockout response. Production remains unchanged.
