"""Loyalock SOC console: the defenders' tool, separate from FreshCart.

Analysts sign in here to watch FreshCart's security events, follow a session's
timeline, review who opened which member records, and (from Phase 2) triage
alerts raised by detection rules. It always runs hardened, whatever the lab
mode, and it can't change the lab mode: only lab.py can.
"""
import json
import sys
import traceback
from functools import wraps
from pathlib import Path

from flask import (Flask, Response, abort, flash, g, redirect, render_template, request,
                   session, url_for)

from loyalock import config, playbooks, risk, validate
from loyalock.detections import RULES
from loyalock.security_store import (ALERT_STATUSES, BLOCK_KINDS, CLOSED_STATUSES, FILTERABLE,
                                     SecurityStore, minutes_between, now_utc)
from loyalock.web import check_csrf, client_ip, install, rotate_session

HERE = Path(__file__).resolve().parent
PAGE_SIZE = 50
FILTER_FIELDS = ("event_type", "portal", "outcome", "actor", "session_id", "request_id",
                 "src_ip")


def _block_label(kind, value):
    return {"session": f"Block session {value}", "ip": f"Block IP {value}",
            "staff_account": f"Lock staff account {value}",
            "member_account": f"Lock rewards account {value}",
            "redemptions": "Freeze all redemptions"}[kind]


def create_app(data_dir=None):
    data_dir = config.data_dir(data_dir)
    app = Flask(__name__, template_folder=str(HERE / "templates"),
                static_folder=str(HERE / "static"))
    app.secret_key = config.secret_key()
    store = SecurityStore(data_dir)
    app.config.update(STORE=store)
    install(app, store, "soc", always_hardened=True)

    @app.template_filter("cell")
    def cell(value):
        """Make any value safe inside a Markdown table cell."""
        return str(value if value is not None else "").replace("|", "\\|").replace("\n", " ")

    @app.template_filter("duration")
    def duration(minutes):
        """3.5 -> '3 min 30 s'; 130 -> '2 h 10 min'."""
        if minutes is None:
            return "—"
        seconds = round(minutes * 60)
        if seconds < 60:
            return f"{seconds} s"
        if seconds < 3600:
            m, s = divmod(seconds, 60)
            return f"{m} min" + (f" {s} s" if s else "")
        h, m = divmod(round(minutes), 60)
        return f"{h} h" + (f" {m} min" if m else "")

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

    def risk_scores(force=False):
        """Score recent activity with the risk model (and raise LL-009 alerts).
        A scoring problem never takes the console down."""
        try:
            return risk.refresh(store, data_dir, force=force)
        except Exception:                                # pragma: no cover - safety net
            traceback.print_exc(file=sys.stderr)
            return None, []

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
        previous = rotate_session(store)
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
        rotate_session(store)
        return redirect(url_for("login"))

    # ---- pages ------------------------------------------------------------
    @app.route("/")
    @analyst_required
    def overview():
        model, scored = risk_scores()
        recent, _ = store.events({"app": "freshcart"}, limit=200)
        notable = [e for e in recent if e["outcome"] in ("failure", "denied", "error")
                   or e["event_type"] in ("rewards.redeem", "member.view")][:15]
        return render_template("overview.html", s=store.summary(),
                               failures=store.failed_logins_by_portal(), notable=notable,
                               frozen=store.redemptions_frozen(),
                               latest_alerts=store.alerts(open_only=True)[:5],
                               model=model, top_risk=scored[:3],
                               metrics=store.response_metrics())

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
        alert = None
        if request.form.get("alert_id", "").isdigit():
            alert = store.alert(int(request.form["alert_id"]))
        block_id, created = store.add_block(kind, value, reason, session["analyst"],
                                            alert_id=alert["id"] if alert else None)
        event("response.block", "success", session["analyst"], block_id=block_id, kind=kind,
              value=value if kind != "redemptions" else "all", reason=reason, new=created,
              alert_id=alert["id"] if alert else None)
        if alert:                                   # containment steps tick themselves
            for step_id in playbooks.steps_completed_by_block(alert["rule_id"], kind):
                if step_id not in alert["playbook"]:
                    store.set_playbook_step(alert["id"], step_id, True, session["analyst"])
                    event("alert.playbook", "success", session["analyst"], alert_id=alert["id"],
                          step=step_id, done=True, via=f"block #{block_id}")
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
        risk_scores()
        view = request.args.get("view", "open")
        if view == "open":
            rows = store.alerts(open_only=True)
        elif view in ALERT_STATUSES:
            rows = store.alerts(status=view)
        else:
            view, rows = "all", store.alerts()
        return render_template("alerts.html", alerts=rows, view=view,
                               counts=store.alert_counts(), statuses=ALERT_STATUSES)

    def related_events(alert):
        if alert["session_id"]:
            return store.session_timeline(alert["session_id"])[-50:]
        if alert["src_ip"]:
            return store.events({"src_ip": alert["src_ip"]}, limit=50)[0][::-1]
        return []

    def alert_accounts(alert, related):
        """Accounts involved in an alert: signed-in accounts seen in its events, plus the
        account the rule itself names. Honey accounts aren't real, so aren't offered."""
        staff = {e["actor"] for e in related
                 if e["portal"] == "staff" and e["actor_role"] and e["actor"]}
        members = {e["actor"] for e in related
                   if e["portal"] == "rewards" and e["actor_role"] == "member" and e["actor"]}
        d = alert["details"]
        if alert["rule_id"] in ("LL-006", "LL-008") and alert["rule_key"]:
            staff.add(alert["rule_key"])
        if alert["rule_id"] == "LL-007" and d.get("account"):
            members.add(d["account"])
        if alert["rule_id"] == "LL-009":
            # Only accounts that actually signed in can be locked; names that were only
            # typed at a sign-in form aren't accounts. (Older alerts lack "signed_in":
            # keep the names seen signed in among the related events.)
            names = d.get("signed_in")
            if names is None:
                seen = {e["actor"] for e in related if e["actor_role"]}
                names = [n for n in d.get("accounts") or [] if n in seen]
            for name in names:
                (staff if d.get("portal") == "staff" else members).add(name)
        return sorted(staff), sorted(members)

    def playbook_view(alert, related):
        """Each step of the alert's playbook with its state and what its action points to."""
        book = playbooks.for_rule(alert["rule_id"])
        if book is None:
            return None
        staff, members = alert_accounts(alert, related)
        active = {(b["kind"], b["value"]) for b in store.blocks(active=True)}
        actor = (staff or members or [None])[0]
        links = {
            "timeline": url_for("session_view", session_id=alert["session_id"])
            if alert["session_id"] else None,
            "events_source": url_for("events", src_ip=alert["src_ip"]) if alert["src_ip"] else None,
            "events_actor": url_for("events", actor=actor) if actor else None,
            "db_errors": url_for("events", event_type="db.query", outcome="error",
                                 src_ip=alert["src_ip"]) if alert["src_ip"] else None,
            "record_access": url_for("audit"),
            "risk": url_for("risk_view"),
            "response": url_for("response"),
        }
        values = {"session": [alert["session_id"]] if alert["session_id"] else [],
                  "ip": [alert["src_ip"]] if alert["src_ip"] else [],
                  "staff_account": staff, "member_account": members, "redemptions": ["all"]}
        phases = []
        for key, label in playbooks.PHASES:
            steps = []
            for s in book.phase(key):
                done = alert["playbook"].get(s.step_id)
                targets = [{"kind": kind, "value": value, "blocked": (kind, value) in active,
                            "label": _block_label(kind, value)}
                           for kind in s.block_kinds for value in values.get(kind, [])]
                steps.append({"step": s, "done": done, "targets": targets,
                              "link": links.get(s.action) if s.action in playbooks.LINK_ACTIONS
                              else None,
                              "unavailable": bool(s.block_kinds) and not targets})
            phases.append({"key": key, "label": label, "steps": steps})
        required = [s for s in book.required]
        done_required = [s for s in required if s.step_id in alert["playbook"]]
        return {"book": book, "phases": phases, "done": len(alert["playbook"]),
                "total": len(book.steps), "required": len(required),
                "required_done": len(done_required)}

    def response_times(alert):
        out = []
        for stage, label in (("acknowledged", "Acknowledged"), ("contained", "Contained"),
                             ("closed", "Closed")):
            if alert.get(stage):
                out.append((label, minutes_between(alert["created"], alert[stage])))
        return out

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
            book = playbooks.for_rule(alert["rule_id"])
            closing = status in CLOSED_STATUSES and alert["status"] not in CLOSED_STATUSES
            missing = [s for s in (book.required if book else [])
                       if s.step_id not in alert["playbook"] and s.step_id != "close-note"]
            if closing and not note and "close-note" not in alert["playbook"]:
                if status == "false_positive":
                    flash("Say why this is a false positive. It goes on the record, and it's "
                          "how detection gets better.")
                elif missing:
                    flash(f"{len(missing)} required playbook step"
                          f"{'s are' if len(missing) > 1 else ' is'} not done: "
                          + "; ".join(s.text.rstrip('.') for s in missing)
                          + ". Do them, or add a note explaining why you're closing anyway.")
                else:
                    flash("Add a closing note: what happened, what you did and anything "
                          "left open.")
                return redirect(url_for("alert_view", alert_id=alert_id))
            store.update_alert(alert_id, session["analyst"], status=status, assign=assign,
                               note=note)
            event("alert.update", "success", session["analyst"], alert_id=alert_id,
                  rule_id=alert["rule_id"], status_from=alert["status"],
                  status_to=status or alert["status"], assigned=assign, noted=bool(note),
                  skipped_steps=[s.step_id for s in missing] if closing else [])
            if closing and note and book and "close-note" not in alert["playbook"]:
                store.set_playbook_step(alert_id, "close-note", True, session["analyst"])
            flash("Alert closed with skipped steps recorded in your note." if closing and missing
                  else "Alert updated.", "ok")
            return redirect(url_for("alert_view", alert_id=alert_id))
        related = related_events(alert)
        return render_template("alert.html", a=alert, rule=RULES.get(alert["rule_id"]),
                               related=related, statuses=ALERT_STATUSES,
                               pb=playbook_view(alert, related), times=response_times(alert),
                               blocks=store.alert_blocks(alert_id))

    @app.route("/alerts/<int:alert_id>/step", methods=["POST"])
    @analyst_required
    def alert_step(alert_id):
        if not check_csrf():
            abort(400)
        alert = store.alert(alert_id)
        book = playbooks.for_rule(alert["rule_id"]) if alert else None
        step = book.step(request.form.get("step", "")) if book else None
        if step is None:
            abort(404 if alert is None else 400)
        done = request.form.get("done") == "1"
        store.set_playbook_step(alert_id, step.step_id, done, session["analyst"])
        event("alert.playbook", "success", session["analyst"], alert_id=alert_id,
              step=step.step_id, done=done)
        return redirect(url_for("alert_view", alert_id=alert_id) + "#playbook")

    @app.route("/alerts/<int:alert_id>/report.md")
    @analyst_required
    def alert_report(alert_id):
        alert = store.alert(alert_id)
        if alert is None:
            abort(404)
        related = related_events(alert)
        text = render_template("report.md", a=alert, rule=RULES.get(alert["rule_id"]),
                               pb=playbook_view(alert, related), times=response_times(alert),
                               blocks=store.alert_blocks(alert_id), related=related[-25:],
                               generated=now_utc(), analyst=session.get("analyst_name"))
        event("alert.report", "success", session["analyst"], alert_id=alert_id)
        return Response(text, mimetype="text/markdown", headers={
            "Content-Disposition": f'attachment; filename="loyalock-incident-{alert_id}.md"'})

    @app.route("/risk")
    @analyst_required
    def risk_view():
        model, scored = risk_scores(force=True)
        show = request.args.get("show", "top")
        rows = [r for r in scored if r["flagged"]] if show == "flagged" else scored[:25]
        alert_ids = {}
        if scored:
            for a in store.alerts():
                if a["rule_id"] == "LL-009":
                    alert_ids[a["rule_key"]] = a["id"]
        return render_template("risk.html", model=model, rows=rows, show=show,
                               flagged=sum(r["flagged"] for r in scored), total=len(scored),
                               alert_ids=alert_ids)

    @app.route("/risk/model")
    @analyst_required
    def model_card():
        return render_template("model.html", model=risk.load(data_dir), gate=validate.GATE,
                               min_repeats=validate.MIN_REPEATS_PASSED,
                               features=risk.PORTAL_FEATURES, phrases=risk.PHRASES)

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

    if not set(FILTER_FIELDS) <= set(FILTERABLE):     # a check that survives python -O
        raise RuntimeError("SOC filter fields must be filterable event columns")
    return app
