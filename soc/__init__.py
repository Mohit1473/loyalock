"""Loyalock SOC console: the defenders' tool, separate from FreshCart.

Analysts sign in here to watch FreshCart's security events, follow a session's
timeline, review who opened which member records, and (from Phase 2) triage
alerts raised by detection rules. It always runs hardened, whatever the lab
mode, and it can't change the lab mode: only lab.py can.
"""
import json
from functools import wraps
from pathlib import Path

from flask import (Flask, Response, abort, flash, g, redirect, render_template, request,
                   session, url_for)

from loyalock import config
from loyalock.detections import RULES
from loyalock.security_store import ALERT_STATUSES, BLOCK_KINDS, FILTERABLE, SecurityStore
from loyalock.web import check_csrf, client_ip, install, rotate_session

HERE = Path(__file__).resolve().parent
PAGE_SIZE = 50
FILTER_FIELDS = ("event_type", "portal", "outcome", "actor", "session_id", "request_id",
                 "src_ip")


def create_app(data_dir=None):
    data_dir = config.data_dir(data_dir)
    app = Flask(__name__, template_folder=str(HERE / "templates"),
                static_folder=str(HERE / "static"))
    app.secret_key = config.secret_key()
    store = SecurityStore(data_dir)
    app.config.update(STORE=store)
    install(app, store, "soc", always_hardened=True)

    @app.context_processor
    def template_globals():
        open_alerts = 0
        if session.get("analyst"):
            counts = store.alert_counts()
            open_alerts = counts.get("new", 0) + counts.get("investigating", 0)
        return {"mode": g.get("mode"), "analyst": session.get("analyst_name"),
                "open_alerts": open_alerts, "rules": RULES}

    def event(event_type, outcome, actor=None, **details):
        store.log(app="soc", portal="soc", event_type=event_type, outcome=outcome,
                  mode=g.mode, request_id=g.request_id, session_id=session.get("sid"),
                  actor=actor, actor_role="analyst" if actor else None, src_ip=client_ip(),
                  user_agent=request.headers.get("User-Agent", "")[:200], details=details)

    def analyst_required(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            if "analyst" not in session:
                return redirect(url_for("login", next=request.path))
            return view(*args, **kwargs)
        return wrapper

    def current_filters():
        return {k: request.args.get(k, "").strip() for k in FILTER_FIELDS
                if request.args.get(k, "").strip()}

    # ---- sign in ----------------------------------------------------------
    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "GET":
            return render_template("login.html")
        if not check_csrf():
            abort(400)
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        ip = client_ip()
        if (store.recent_failures("soc", config.LOCKOUT_MINUTES, ip=ip, any_mode=True)
                >= config.LOCKOUT_FAILURES or
                store.recent_failures("soc", config.LOCKOUT_MINUTES, username=username,
                                      any_mode=True) >= config.LOCKOUT_FAILURES):
            event("auth.login", "failure", username, reason="locked_out")
            flash(f"Too many failed attempts. Try again in {config.LOCKOUT_MINUTES} minutes.")
            return render_template("login.html"), 429

        user = store.check_analyst(username, password)
        if user is None:
            event("auth.login", "failure", username, reason="bad_credentials")
            flash("Wrong username or password.")
            return render_template("login.html"), 401
        previous = rotate_session()
        session["analyst"] = user["username"]
        session["analyst_name"] = user["display_name"]
        event("auth.login", "success", user["username"], reason="ok",
              previous_session=previous)
        target = request.args.get("next", "")
        return redirect(target if target.startswith("/") and not target.startswith("//")
                        else url_for("overview"))

    @app.route("/logout", methods=["POST"])
    def logout():
        if not check_csrf():
            abort(400)
        event("auth.logout", "success", session.get("analyst"))
        session.clear()
        return redirect(url_for("login"))

    # ---- pages ------------------------------------------------------------
    @app.route("/")
    @analyst_required
    def overview():
        recent, _ = store.events({"app": "freshcart"}, limit=200)
        notable = [e for e in recent if e["outcome"] in ("failure", "denied", "error")
                   or e["event_type"] in ("rewards.redeem", "member.view")][:15]
        return render_template("overview.html", s=store.summary(),
                               failures=store.failed_logins_by_portal(), notable=notable,
                               frozen=store.redemptions_frozen(),
                               latest_alerts=store.alerts(open_only=True)[:5])

    @app.route("/events")
    @analyst_required
    def events():
        filters = current_filters()
        search = request.args.get("q", "").strip()
        page = max(1, request.args.get("page", 1, type=int))
        rows, total = store.events(filters, limit=PAGE_SIZE, offset=(page - 1) * PAGE_SIZE,
                                   search=search or None)
        return render_template("events.html", rows=rows, total=total, page=page,
                               pages=max(1, -(-total // PAGE_SIZE)), filters=filters,
                               search=search, types=store.distinct("event_type"),
                               portals=store.distinct("portal"))

    @app.route("/events/export.jsonl")
    @analyst_required
    def export():
        filters = current_filters()
        search = request.args.get("q", "").strip() or None
        event("soc.export", "success", session["analyst"], filters=filters, search=search)

        def generate():
            for e in store.iter_events(filters, search):
                yield json.dumps(e, default=str) + "\n"
        return Response(generate(), mimetype="application/x-ndjson",
                        headers={"Content-Disposition":
                                 "attachment; filename=loyalock-events.jsonl"})

    @app.route("/sessions/<session_id>")
    @analyst_required
    def session_view(session_id):
        rows = store.session_timeline(session_id)
        if not rows:
            abort(404)
        actors = sorted({e["actor"] for e in rows if e["actor"]})
        ips = sorted({e["src_ip"] for e in rows if e["src_ip"]})
        # Accounts this session was signed in as (an actor with a role, not a guess)
        staff = sorted({e["actor"] for e in rows if e["portal"] == "staff" and e["actor_role"]})
        members = sorted({e["actor"] for e in rows if e["portal"] == "rewards"
                          and e["actor_role"] == "member"})
        blocks = {(b["kind"], b["value"]) for b in store.blocks(active=True)}
        return render_template("session.html", sid=session_id, rows=rows, actors=actors,
                               ips=ips, staff_accounts=staff, member_accounts=members,
                               blocked=blocks)

    # ---- response: live containment ---------------------------------------
    def back_to(default="response"):
        target = request.form.get("next", "")
        return redirect(target if target.startswith("/") and not target.startswith("//")
                        else url_for(default))

    @app.route("/response")
    @analyst_required
    def response():
        return render_template("response.html", active=store.blocks(active=True),
                               lifted=store.blocks(active=False, limit=20),
                               kinds=BLOCK_KINDS, frozen=store.redemptions_frozen(),
                               prefill={k: request.args.get(k, "") for k in ("kind", "value")})

    @app.route("/response/block", methods=["POST"])
    @analyst_required
    def add_block():
        if not check_csrf():
            abort(400)
        kind = request.form.get("kind", "")
        value = request.form.get("value", "").strip()
        reason = request.form.get("reason", "").strip()
        if kind not in BLOCK_KINDS:
            flash("Choose what to block.")
            return back_to()
        if kind != "redemptions" and not value:
            flash(f"Enter the {BLOCK_KINDS[kind].lower()} to block.")
            return back_to()
        if not reason:
            flash("Give a reason. It goes on the incident record.")
            return back_to()
        block_id, created = store.add_block(kind, value, reason, session["analyst"])
        event("response.block", "success", session["analyst"], block_id=block_id, kind=kind,
              value=value if kind != "redemptions" else "all", reason=reason, new=created)
        if kind == "redemptions":
            flash("Lockdown started: all redemptions are frozen." if created
                  else "Lockdown was already active.", "ok")
        else:
            flash(f"{BLOCK_KINDS[kind]} blocked: {value}"
                  + ("." if created else " (it was already blocked)."), "ok")
        return back_to()

    @app.route("/response/lift/<int:block_id>", methods=["POST"])
    @analyst_required
    def lift_block(block_id):
        if not check_csrf():
            abort(400)
        lifted = store.lift_block(block_id, session["analyst"])
        if lifted is None:
            flash("That block was already lifted.")
        else:
            event("response.lift", "success", session["analyst"], block_id=block_id,
                  kind=lifted["kind"], value=lifted["value"])
            flash(f"Lifted block #{block_id}.", "ok")
        return back_to()

    @app.route("/audit")
    @analyst_required
    def audit():
        per_staff, recent = store.record_access()
        return render_template("audit.html", per_staff=per_staff, recent=recent)

    @app.route("/alerts")
    @analyst_required
    def alerts():
        view = request.args.get("view", "open")
        if view == "open":
            rows = store.alerts(open_only=True)
        elif view in ALERT_STATUSES:
            rows = store.alerts(status=view)
        else:
            view, rows = "all", store.alerts()
        return render_template("alerts.html", alerts=rows, view=view,
                               counts=store.alert_counts(), statuses=ALERT_STATUSES)

    @app.route("/alerts/<int:alert_id>", methods=["GET", "POST"])
    @analyst_required
    def alert_view(alert_id):
        alert = store.alert(alert_id)
        if alert is None:
            abort(404)
        if request.method == "POST":
            if not check_csrf():
                abort(400)
            status = request.form.get("status") or None
            if status is not None and status not in ALERT_STATUSES:
                abort(400)
            note = request.form.get("note", "").strip()
            assign = request.form.get("assign") == "me"
            if status == alert["status"] and not note and not assign:
                flash("Nothing changed.")
                return redirect(url_for("alert_view", alert_id=alert_id))
            store.update_alert(alert_id, session["analyst"], status=status, assign=assign,
                               note=note)
            event("alert.update", "success", session["analyst"], alert_id=alert_id,
                  rule_id=alert["rule_id"], status_from=alert["status"],
                  status_to=status or alert["status"], assigned=assign, noted=bool(note))
            flash("Alert updated.", "ok")
            return redirect(url_for("alert_view", alert_id=alert_id))
        related = (store.session_timeline(alert["session_id"])[-50:]
                   if alert["session_id"] else
                   store.events({"src_ip": alert["src_ip"]}, limit=50)[0][::-1]
                   if alert["src_ip"] else [])
        return render_template("alert.html", a=alert, rule=RULES.get(alert["rule_id"]),
                               related=related, statuses=ALERT_STATUSES)

    # ---- errors -----------------------------------------------------------
    @app.errorhandler(400)
    def bad_request(_):
        return render_template("error.html", code=400,
                               message="This form expired. Refresh the page and try again."), 400

    @app.errorhandler(403)
    def forbidden(e):
        return render_template("error.html", code=403,
                               message="The SOC console only accepts connections from this "
                                       "computer." if e.description == "local_only"
                               else "Access denied."), 403

    @app.errorhandler(404)
    def not_found(_):
        return render_template("error.html", code=404, message="Nothing found there."), 404

    assert set(FILTER_FIELDS) <= set(FILTERABLE)
    return app
