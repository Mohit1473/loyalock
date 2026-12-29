"""Web plumbing shared by FreshCart and the SOC console.

  install()                local-only guard, request and session IDs, the lab mode
  csrf_token()/check_csrf  protection against cross-site request forgery
  security headers         CSP, framing, MIME sniffing, referrer, permissions
  ModeAwareSession         session cookie flags that follow the lab mode

FreshCart turns the protections on only in secure mode. The SOC console is the
defenders' own tool, so it always runs hardened.
"""
import hmac
import ipaddress
import secrets
from datetime import timedelta
from zoneinfo import ZoneInfo
from datetime import datetime

from flask import abort, g, request, session
from flask.sessions import SecureCookieSessionInterface
from werkzeug.exceptions import NotFound

from . import config

SECURITY_HEADERS = {
    "Content-Security-Policy": ("default-src 'self'; script-src 'self'; style-src 'self'; "
                                "img-src 'self' data:; frame-ancestors 'none'; "
                                "base-uri 'self'; form-action 'self'"),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Opener-Policy": "same-origin",
}


class ModeAwareSession(SecureCookieSessionInterface):
    """Secure mode: HttpOnly + SameSite=Lax (+ Secure over HTTPS).
    Vulnerable mode: script-readable cookie with no SameSite (a flaw on purpose)."""

    def get_cookie_httponly(self, app):
        return bool(g.get("hardened", True))

    def get_cookie_samesite(self, app):
        return "Lax" if g.get("hardened", True) else None

    def get_cookie_secure(self, app):
        return bool(g.get("hardened", True)) and config.https_cookies()


def install(app, store, app_name, always_hardened=False):
    """Wire the guard, IDs, mode and headers into a Flask app."""
    nets = config.trusted_networks()
    app.session_interface = ModeAwareSession()
    app.config.update(SESSION_COOKIE_NAME=f"{app_name}_session",
                      PERMANENT_SESSION_LIFETIME=timedelta(minutes=config.SESSION_MINUTES))

    @app.before_request
    def _context():
        try:
            ip = ipaddress.ip_address(request.remote_addr or "")
        except ValueError:
            abort(403, description="local_only")
        if not any(ip in n for n in nets):
            abort(403, description="local_only")        # local-only, always
        g.request_id = secrets.token_hex(6)
        g.mode = store.get_mode()
        g.hardened = always_hardened or g.mode == "secure"
        if g.hardened and "sid" in session and store.session_ended(session["sid"]):
            session.clear()                             # a copy of a signed-out cookie
        session.permanent = g.hardened                  # idle expiry in secure mode
        session.setdefault("sid", secrets.token_hex(6))

    @app.after_request
    def _headers(response):
        response.headers["X-Request-ID"] = g.get("request_id", "")
        if g.get("hardened"):
            for name, value in SECURITY_HEADERS.items():
                response.headers.setdefault(name, value)
            if response.mimetype == "text/html":
                response.headers.setdefault("Cache-Control", "no-store")
        return response

    @app.teardown_request
    def _finish_sign_in(_error):
        """Runs last, even after a crash, so a sign-in never keeps its place."""
        if g.get("sign_in_place"):
            store.finish_sign_in(g.sign_in_place)

    @app.errorhandler(OverflowError)
    def _number_too_big(_error):
        """A number too big for the database can't match any record, so it's a 404."""
        return app.handle_user_exception(NotFound())

    @app.template_filter("local_time")
    def _local_time(ts, fmt="%d %b %H:%M:%S"):
        if not ts:
            return ""
        dt = datetime.fromisoformat(ts)
        return dt.astimezone(ZoneInfo(config.DISPLAY_TZ)).strftime(fmt)

    app.jinja_env.globals["csrf_token"] = csrf_token


def rotate_session(store):
    """End this session and start a new one. At login, a session planted earlier can't be
    reused (session fixation). At sign-out, a copied cookie stops working.
    Returns the old ID so the event log can link the two."""
    old = session.get("sid")
    if old:
        store.end_session(old, keep_minutes=config.SESSION_MINUTES + 5)
    session.clear()
    session["sid"] = secrets.token_hex(6)
    return old


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


def check_csrf():
    """True if the submitted form carries this session's CSRF token."""
    sent = request.form.get("csrf_token", "")
    expected = session.get("csrf", "")
    return bool(expected) and hmac.compare_digest(sent, expected)


def may_sign_in(store, portal, username, any_mode=False):
    """False if this address or account has had too many failed sign-ins."""
    g.sign_in_place = store.start_sign_in(portal, client_ip(), username, config.LOCKOUT_MINUTES,
                                          config.LOCKOUT_FAILURES, any_mode=any_mode)
    return g.sign_in_place is not None


def is_local_path(target):
    """True if a "next" address stays on this site.

    //evil.com and /\\evil.com lead to another site. So does a hidden tab or line break
    before the second slash, because browsers and Flask drop those characters."""
    return target.startswith("/") and target[1:2] not in ("/", "\\") and target.isprintable()


def client_ip():
    # Deliberately not trusting X-Forwarded-For: anyone can send that header.
    return request.remote_addr
