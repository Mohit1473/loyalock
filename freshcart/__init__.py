"""FreshCart: the target. A fictional supermarket's staff portal and rewards app.

FreshCart knows nothing about the SOC console. It only writes security events,
the way a real application sends its logs to a security team. The lab mode is
set from outside with lab.py, never from inside the shop.
"""
import time
from functools import wraps
from pathlib import Path

from flask import (Flask, abort, flash, g, redirect, render_template, request,
                   session, url_for)

from loyalock import config
from loyalock import queries as q
from loyalock.data import POINTS_PER_VOUCHER, VOUCHER_VALUE
from loyalock.security_store import SecurityStore
from loyalock.web import check_csrf, client_ip, install, may_sign_in, rotate_session

HERE = Path(__file__).resolve().parent


def create_app(data_dir=None):
    data_dir = config.data_dir(data_dir)
    shop_db = data_dir / config.SHOP_DB_NAME
    if not shop_db.exists():
        raise SystemExit(f"No FreshCart database at {shop_db}. Run:  python lab.py --reset")

    app = Flask(__name__, template_folder=str(HERE / "templates"),
                static_folder=str(HERE / "static"))
    app.secret_key = config.secret_key()
    store = SecurityStore(data_dir)
    app.config.update(SHOP_DB=shop_db, STORE=store)
    install(app, store, "freshcart")

    # ---- context ----------------------------------------------------------
    @app.context_processor
    def template_globals():
        return {"mode": g.get("mode"), "staff": session.get("staff"),
                "staff_role": session.get("staff_role"),
                "member_name": session.get("member_name"),
                "points_per_voucher": POINTS_PER_VOUCHER, "voucher_value": VOUCHER_VALUE}

    def event(event_type, outcome, portal, actor=None, actor_role=None, target=None, **details):
        """Write one security event with the request context filled in."""
        store.log(app="freshcart", portal=portal, event_type=event_type, outcome=outcome,
                  mode=g.mode, request_id=g.request_id, session_id=session.get("sid"),
                  actor=actor, actor_role=actor_role, src_ip=client_ip(),
                  user_agent=request.headers.get("User-Agent", "")[:200],
                  target=target, details=details)

    def current_actor(portal):
        if portal == "staff":
            return session.get("staff"), session.get("staff_role")
        return session.get("member_email"), "member" if session.get("member_email") else None

    def run_logged(portal, func, *args):
        """Run a query function, time it, and record a db.query event."""
        start = time.perf_counter()
        result, sql, params, error = None, None, None, None
        try:
            result, sql, params = func(*args)
        except q.QueryError as exc:
            error, sql, params = str(exc), exc.sql, exc.params
        actor, role = current_actor(portal)
        event("db.query", "error" if error else "success", portal, actor, role,
              sql=sql, params=params, rows=_count_rows(result),
              duration_ms=round((time.perf_counter() - start) * 1000, 3), error=error)
        return result, error

    def requires(key, login_view):
        def decorator(view):
            @wraps(view)
            def wrapper(*args, **kwargs):
                if key not in session:
                    return redirect(url_for(login_view))
                return view(*args, **kwargs)
            return wrapper
        return decorator

    def csrf_ok(portal):
        """Secure mode rejects forms without a valid token. Vulnerable mode doesn't check."""
        if not g.hardened or check_csrf():
            return True
        actor, role = current_actor(portal)
        event("security.csrf_rejected", "denied", portal, actor, role, path=request.path)
        return False

    def lock_seconds(portal, username=None):
        """Seconds left on a sign-in lockout for this visitor (and account, if given).
        Secure mode only: the vulnerable build has no lockout."""
        if not g.hardened:
            return 0
        args = (portal, config.LOCKOUT_MINUTES, config.LOCKOUT_FAILURES)
        seconds = store.lockout_seconds(*args, ip=client_ip())
        if username:
            seconds = max(seconds, store.lockout_seconds(*args, username=username))
        return seconds

    def locked_out(portal, username):
        return lock_seconds(portal, username) > 0

    def login_page(template, portal, status=200, username=None):
        """Render a sign-in page. While locked, the form is frozen with a countdown.
        The freeze is only for people: the server refuses every attempt anyway."""
        return render_template(template, locked_for=lock_seconds(portal, username)), status

    def sign_in(portal, values):
        """Start the signed-in session. Secure mode issues a new session ID."""
        previous = rotate_session(store) if g.hardened else None
        session.update(values)
        return previous

    def end_session(keys):
        """Secure mode discards the whole session and its ID at sign-out.
        Vulnerable mode only forgets who was signed in, keeping the same ID."""
        if g.hardened:
            rotate_session(store)
        else:
            for key in keys:
                session.pop(key, None)

    # ---- containment: blocks set by analysts in the SOC console -----------
    @app.before_request
    def enforce_blocks():
        """Applies in both modes: containment works even on the vulnerable build."""
        if request.endpoint == "static":
            return None
        block = store.matching_block(session_id=session.get("sid"), ip=client_ip(),
                                     staff=session.get("staff"),
                                     member=session.get("member_email"))
        if block is None:
            return None
        portal = ("staff" if request.path.startswith("/staff")
                  else "rewards" if request.path.startswith("/rewards") else None)
        if session.get("staff"):
            actor, role = session.get("staff"), session.get("staff_role")
        else:
            actor, role = current_actor("rewards")
        event("security.blocked", "denied", portal, actor, role, target=block["value"],
              block_id=block["id"], kind=block["kind"], path=request.path)
        # Sign the visitor out. A blocked session keeps its ID, so the cookie stays blocked.
        for key in ("staff", "staff_role", "member_id", "member_email", "member_name"):
            session.pop(key, None)
        return render_template("blocked.html", block=block), 403

    def account_locked(portal, account):
        kind = "staff" if portal == "staff" else "member"
        return store.matching_block(**{kind: account})

    # ---- home -------------------------------------------------------------
    @app.route("/")
    def index():
        return render_template("home.html")

    # ---- staff portal -----------------------------------------------------
    @app.route("/staff/login", methods=["GET", "POST"])
    def staff_login():
        if request.method == "GET":
            return login_page("staff_login.html", "staff")
        if not csrf_ok("staff"):
            abort(400)
        username = request.form.get("username", "")
        password = request.form.get("password", "")

        if g.hardened and not may_sign_in(store, "staff", username):
            event("auth.login", "failure", "staff", username, reason="locked_out")
            return login_page("staff_login.html", "staff", 429, username)

        func = q.staff_login_secure if g.hardened else q.staff_login_vulnerable
        # In vulnerable mode the built query, password included, reaches the
        # log as-is. That is one of the flaws secure mode fixes.
        row, error = run_logged("staff", func, app.config["SHOP_DB"], username, password)
        if row is not None and account_locked("staff", row["username"]):
            event("auth.login", "failure", "staff", row["username"], row["role"],
                  reason="account_locked")
            flash("This account is locked. Contact FreshCart security.")
            return login_page("staff_login.html", "staff", 403)
        if row is not None:
            previous = sign_in("staff", {"staff": row["username"], "staff_role": row["role"]})
            event("auth.login", "success", "staff", row["username"], row["role"],
                  reason="ok", previous_session=previous)
            return redirect(url_for("staff_members"))

        event("auth.login", "failure", "staff", username,
              reason="db_error" if error else "bad_credentials")
        if not locked_out("staff", username):
            flash(f"Database error: {error}" if error and not g.hardened   # FLAW: leaks internals
                  else "Wrong username or password.")                      # FIX: generic
        return login_page("staff_login.html", "staff", 401, username)

    @app.route("/staff/logout", methods=["POST"])
    def staff_logout():
        if not csrf_ok("staff"):
            abort(400)
        event("auth.logout", "success", "staff", *current_actor("staff"))
        end_session(("staff", "staff_role"))
        return redirect(url_for("staff_login"))

    @app.route("/staff/members")
    @requires("staff", "staff_login")
    def staff_members():
        term = request.args.get("q", "")
        rows, error = [], None
        if term:
            func = q.member_search_secure if g.hardened else q.member_search_vulnerable
            rows, error = run_logged("staff", func, app.config["SHOP_DB"], term)
            event("member.search", "error" if error else "success", "staff",
                  *current_actor("staff"), term=term[:200], results=len(rows or []),
                  member_ids=_member_ids(rows))
            if error:
                rows = []
                error = "Search failed." if g.hardened else f"Database error: {error}"
        return render_template("staff_members.html", term=term, rows=rows or [], error=error,
                               can_open=g.mode == "vulnerable" or
                               q.can_view_profile(session.get("staff_role")))

    @app.route("/staff/members/<int:member_id>")
    @requires("staff", "staff_login")
    def staff_member(member_id):
        actor, role = current_actor("staff")
        if g.hardened and not q.can_view_profile(role):            # FIX: role check
            event("member.view", "denied", "staff", actor, role, target=member_id,
                  reason="role_not_permitted")
            abort(403)
        result, error = run_logged("staff", q.member_detail, app.config["SHOP_DB"],
                                   member_id, g.hardened)
        if error or result is None or result[0] is None:
            event("member.view", "failure", "staff", actor, role, target=member_id,
                  reason="not_found")
            abort(404)
        member, txs = result
        event("member.view", "success", "staff", actor, role, target=member_id,
              fields=len(member.keys()))                          # the audit trail
        return render_template("staff_member.html", member=dict(member), txs=txs)

    # ---- rewards app ------------------------------------------------------
    @app.route("/rewards/login", methods=["GET", "POST"])
    def rewards_login():
        if request.method == "GET":
            return login_page("rewards_login.html", "rewards")
        if not csrf_ok("rewards"):
            abort(400)
        email = request.form.get("email", "")
        password = request.form.get("password", "")
        if g.hardened:
            # One spelling per account, so Demo@ and demo@ share the same lockout count
            email = email.strip().lower()

        if g.hardened and not may_sign_in(store, "rewards", email):
            event("auth.login", "failure", "rewards", email, reason="locked_out")
            return login_page("rewards_login.html", "rewards", 429, email)

        func = q.rewards_login_secure if g.hardened else q.rewards_login_vulnerable
        result, error = run_logged("rewards", func, app.config["SHOP_DB"], email, password)
        outcome, row = result if result else ("db_error", None)

        if outcome == "ok" and account_locked("rewards", row["email"]):
            event("auth.login", "failure", "rewards", row["email"], "member",
                  reason="account_locked")
            flash("This account is locked. Contact FreshCart support.")
            return login_page("rewards_login.html", "rewards", 403)
        if outcome == "ok":
            previous = sign_in("rewards", {"member_id": row["id"], "member_email": row["email"],
                                           "member_name": row["first_name"]})
            event("auth.login", "success", "rewards", row["email"], "member",
                  reason="ok", previous_session=previous)
            return redirect(url_for("rewards_home"))

        event("auth.login", "failure", "rewards", email, reason=outcome)
        if g.hardened:
            if not locked_out("rewards", email):
                flash("Email or password is incorrect.")                    # FIX: one answer
        elif outcome == "no_such_email":
            flash("There's no FreshCart Rewards account with that email.")  # FLAW
        elif outcome == "wrong_password":
            flash("Incorrect password for this account.")                   # FLAW
        else:
            flash(f"Database error: {error}")                               # FLAW
        return login_page("rewards_login.html", "rewards", 401, email)

    @app.route("/rewards/logout", methods=["POST"])
    def rewards_logout():
        if not csrf_ok("rewards"):
            abort(400)
        event("auth.logout", "success", "rewards", *current_actor("rewards"))
        end_session(("member_id", "member_email", "member_name"))
        return redirect(url_for("rewards_login"))

    @app.route("/rewards")
    @requires("member_id", "rewards_login")
    def rewards_home():
        result, _ = run_logged("rewards", q.rewards_account, app.config["SHOP_DB"],
                               session["member_id"])
        member, txs, reds = result
        if member is None:                      # deleted while signed in
            rotate_session(store)
            return redirect(url_for("rewards_login"))
        return render_template("rewards_home.html", member=member, txs=txs, reds=reds,
                               max_vouchers=q.MAX_VOUCHERS_PER_REQUEST,
                               frozen=store.redemptions_frozen())

    @app.route("/rewards/redeem", methods=["POST"])
    @requires("member_id", "rewards_login")
    def rewards_redeem():
        if not csrf_ok("rewards"):
            abort(400)
        actor, role = current_actor("rewards")
        try:
            vouchers = int(request.form.get("vouchers", "1"))
        except ValueError:
            flash("Choose how many vouchers to redeem.")
            return redirect(url_for("rewards_home"))

        frozen = store.redemptions_frozen()
        if frozen:
            event("rewards.redeem", "denied", "rewards", actor, role,
                  target=session["member_id"], vouchers=vouchers,
                  reason="redemptions_frozen", block_id=frozen["id"])
            flash("Redemptions are paused while FreshCart security investigates. "
                  "Your points are safe.")
            return redirect(url_for("rewards_home"))

        func = q.redeem_secure if g.hardened else q.redeem_vulnerable
        try:
            done, error = run_logged("rewards", func, app.config["SHOP_DB"],
                                     session["member_id"], vouchers, client_ip())
        except q.RedeemRefused as exc:
            event("rewards.redeem", "denied", "rewards", actor, role,
                  target=session["member_id"], vouchers=vouchers, reason=str(exc))
            flash(str(exc))
            return redirect(url_for("rewards_home"))
        if error:
            event("rewards.redeem", "error", "rewards", actor, role,
                  target=session["member_id"], vouchers=vouchers)
            flash("Redeem failed." if g.hardened else f"Database error: {error}")
        else:
            event("rewards.redeem", "success", "rewards", actor, role,
                  target=session["member_id"], vouchers=done,
                  points=done * POINTS_PER_VOUCHER, value=done * VOUCHER_VALUE)
            flash(f"Redeemed {done} × ${VOUCHER_VALUE:.0f} voucher{'s' if done != 1 else ''}.",
                  "ok")
        return redirect(url_for("rewards_home"))

    # ---- errors -----------------------------------------------------------
    @app.errorhandler(400)
    def bad_request(_):
        return render_template("error.html", code=400,
                               message="This form expired or wasn't sent from FreshCart. "
                                       "Go back, refresh the page and try again."), 400

    @app.errorhandler(403)
    def forbidden(e):
        message = ("FreshCart is only available on this computer."
                   if e.description == "local_only"
                   else "Your role doesn't have access to this page.")
        return render_template("error.html", code=403, message=message), 403

    @app.errorhandler(404)
    def not_found(_):
        return render_template("error.html", code=404,
                               message="That page or record doesn't exist."), 404

    return app


def _member_ids(rows):
    """IDs of the members a search returned, so detection can spot trap records.
    Keep them all: in a full dump, the trap records can be anywhere in the list."""
    ids = []
    for row in rows or []:
        try:
            ids.append(row["id"])
        except (IndexError, KeyError):
            pass
    return ids


def _count_rows(result):
    """How many rows a query function's result represents, for the log."""
    if result is None:
        return 0
    if isinstance(result, list):
        return len(result)
    if isinstance(result, tuple):
        if isinstance(result[0], str):          # (outcome, row) from a login
            return 0 if result[1] is None else 1
        return 0 if result[0] is None else 1    # (member, ...) from a detail view
    if isinstance(result, int):                 # vouchers redeemed
        return result
    return 1
