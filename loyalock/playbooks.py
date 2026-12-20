"""Response playbooks: what an analyst does after each kind of alert.

Every detection (LL-001 to LL-009) has a checklist in four phases:

* investigate: work out what happened and how far it went,
* contain: stop it, using the SOC's blocks,
* recover: undo the damage and close the gap that allowed it,
* close: record the outcome.

A step can carry an action, which the alert page turns into a link (open the
session, filter the events) or a containment button (lock the account). A
containment step ticks itself when its block is placed from the alert.

Steps marked required must be done before the alert can be resolved, unless the
analyst writes a note explaining why not. That keeps closures deliberate without
making the checklist a cage: a real incident never matches its playbook exactly.

The recovery steps include work outside the lab (resetting passwords, telling
customers). In a real company these go to other teams; here they're recorded as
done when the analyst has decided what should happen.
"""
from dataclasses import dataclass, field

PHASES = (("investigate", "Investigate"), ("contain", "Contain"),
          ("recover", "Recover"), ("close", "Close"))

# What an action does; the console fills in the specifics from the alert.
LINK_ACTIONS = {"timeline", "events_source", "events_actor", "db_errors", "record_access",
                "risk", "response"}
BLOCK_ACTIONS = {"block:session": ("session",), "block:ip": ("ip",),
                 "block:staff_account": ("staff_account",),
                 "block:member_account": ("member_account",),
                 "block:account": ("staff_account", "member_account"),   # whichever was used
                 "block:redemptions": ("redemptions",)}


@dataclass(frozen=True)
class Step:
    step_id: str
    phase: str
    text: str
    why: str
    action: str = None
    required: bool = False

    @property
    def block_kinds(self):
        """The block kinds that complete this step, or () if it isn't a block."""
        return BLOCK_ACTIONS.get(self.action, ())


@dataclass(frozen=True)
class Playbook:
    rule_id: str
    goal: str
    steps: tuple = field(default_factory=tuple)

    def phase(self, name):
        return [s for s in self.steps if s.phase == name]

    def step(self, step_id):
        return next((s for s in self.steps if s.step_id == step_id), None)

    @property
    def required(self):
        return [s for s in self.steps if s.required]


def _close(note_text="Write up what happened, what you did and anything left open."):
    return Step("close-note", "close", note_text,
                "The note is the incident record: the next analyst, an auditor or a "
                "regulator reads it, not your memory.", required=True)


PLAYBOOKS = {p.rule_id: p for p in [
    Playbook("LL-001", "A trap record was touched, so treat it as a likely data dump.", (
        Step("timeline", "investigate", "Open the session timeline and find how the canary "
             "was reached: a search, or a profile opened directly.",
             "A search that returns a canary usually means the search was abused to list "
             "everyone; a direct profile view means someone is walking through IDs.",
             "timeline", required=True),
        Step("injection", "investigate", "Check the same source for database errors or "
             "SQL-shaped input.",
             "Canaries surfacing alongside query errors points to SQL injection rather "
             "than a curious employee.", "db_errors"),
        Step("scope", "investigate", "Check how many other member records this account "
             "opened in the last day.",
             "The size of the exposure decides who has to be told.", "record_access"),
        Step("block-session", "contain", "Block the session.",
             "Stops this browser at its next click, without touching anyone else.",
             "block:session", required=True),
        Step("lock-staff", "contain", "If a staff account was used, lock it.",
             "A stolen or misused staff login keeps working from other browsers until "
             "it's locked.", "block:staff_account"),
        Step("secure-build", "recover", "Make sure FreshCart is in secure mode, and that the "
             "same search no longer returns the canary.",
             "Containment stops this attacker; fixing the flaw stops the next one."),
        Step("breach-check", "recover", "Assess whether members' personal information was "
             "exposed in a way likely to cause serious harm.",
             "In Australia that makes it an eligible data breach under the Notifiable Data "
             "Breaches scheme: affected people and the OAIC must be told.", required=True),
        _close())),
    Playbook("LL-002", "Someone has a list of emails that includes a trap account, which "
             "only exists in FreshCart's database.", (
        Step("source", "investigate", "Look at everything this source address tried.",
             "Honey accounts sit among real ones, so the same list was almost certainly "
             "tried against real members too.", "events_source", required=True),
        Step("success", "investigate", "Check whether any sign-in from this source succeeded.",
             "A success from a credential list means a member account is now in the "
             "attacker's hands.", "events_source"),
        Step("block-ip", "contain", "Block the source address.",
             "Credential lists are worked from a few addresses at a time; blocking one "
             "slows the attack while you look for the rest.", "block:ip"),
        Step("lock-members", "contain", "Lock any rewards account that signed in from this "
             "source.", "Stops points being drained while the owner is contacted.",
             "block:member_account"),
        Step("leak", "recover", "Escalate: a honey account's email has only ever existed in "
             "FreshCart's own database, so member data has leaked from somewhere.",
             "This alert is often the first sign of an earlier, unnoticed breach.",
             required=True),
        Step("resets", "recover", "Ask the owners of any accounts tried to reset their "
             "passwords.", "Their passwords may be on the same list."),
        _close())),
    Playbook("LL-003", "Passwords are being guessed from one source.", (
        Step("targets", "investigate", "See which accounts were targeted.",
             "One account targeted suggests a personal attack; many suggests a script.",
             "events_source", required=True),
        Step("success", "investigate", "Check for a successful sign-in after the failures.",
             "Failures followed by a success is the moment an account is taken over.",
             "events_source", required=True),
        Step("block-ip", "contain", "Block the source address.",
             "The lockout slows guessing; a block stops it.", "block:ip"),
        Step("lock-account", "contain", "If a guess succeeded, lock that account.",
             "The attacker now has a working password.", "block:account"),
        Step("reset", "recover", "Reset the targeted account's password and confirm the "
             "lockout triggered as expected.",
             "A guessed password must be assumed known.", required=True),
        _close())),
    Playbook("LL-004", "Many accounts tried from one source: credential stuffing.", (
        Step("accounts", "investigate", "List the accounts tried from this source.",
             "These are the members whose details are on the attacker's list.",
             "events_source", required=True),
        Step("success", "investigate", "Check whether any of them signed in successfully.",
             "Every success is an account takeover to contain.", "events_source",
             required=True),
        Step("block-ip", "contain", "Block the source address.",
             "Slows the list being worked through.", "block:ip"),
        Step("lock-members", "contain", "Lock any account that signed in from this source.",
             "Protects their points until the owner resets the password.",
             "block:member_account"),
        Step("resets", "recover", "Ask the owners of the accounts tried to reset their "
             "passwords, and suggest they don't reuse passwords.",
             "Credential stuffing works because passwords are reused across sites.",
             required=True),
        _close())),
    Playbook("LL-005", "Input that breaks or reshapes a database query: likely SQL injection.", (
        Step("queries", "investigate", "Look at the queries and errors from this source.",
             "The query log shows whether the input changed what the query did, and how "
             "many rows it returned.", "db_errors", required=True),
        Step("timeline", "investigate", "Open the session timeline to see what happened "
             "before and after.", "Probing usually comes before a successful dump.",
             "timeline"),
        Step("block-session", "contain", "Block the session.",
             "Stops further probing from this browser.", "block:session", required=True),
        Step("lock-staff", "contain", "If a staff login was used, lock it.",
             "The search box is only reachable when signed in, so the account is either "
             "misused or stolen.", "block:staff_account"),
        Step("fix", "recover", "Confirm FreshCart runs parameterised queries (secure mode) "
             "and the same input now does no harm.",
             "Blocking an attacker doesn't fix an injectable query.", required=True),
        Step("canary", "recover", "Check whether any canary alert (LL-001) fired for the "
             "same source.", "A canary hit means data actually left the database."),
        _close())),
    Playbook("LL-006", "One staff account opened far more member profiles than normal.", (
        Step("records", "investigate", "Review which profiles this account opened.",
             "A run of consecutive or unrelated members suggests harvesting rather than "
             "serving customers.", "record_access", required=True),
        Step("legit", "investigate", "Ask the store manager whether there's a business "
             "reason, such as a batch of complaints.",
             "Unusual isn't always malicious, and this is the quickest way to tell.",
             required=True),
        Step("lock-staff", "contain", "If there's no good reason, lock the staff account.",
             "Stops further access from any browser.", "block:staff_account"),
        Step("block-session", "contain", "Block the session.",
             "Ends the current activity immediately.", "block:session"),
        Step("breach-check", "recover", "Assess whether the records opened amount to a "
             "notifiable data breach.",
             "Staff misuse of customer data counts, not only outside attackers.",
             required=True),
        Step("access", "recover", "Review whether this role needs access to full profiles.",
             "Least privilege limits what the next misuse can reach."),
        _close())),
    Playbook("LL-007", "Points are leaving an account faster than normal shoppers spend them.", (
        Step("redemptions", "investigate", "Review the account's recent redemptions.",
             "Shows how many points went, and whether it's still happening.",
             "events_actor", required=True),
        Step("takeover", "investigate", "Check whether the account signed in after failed "
             "attempts, or from an unusual place.",
             "Points theft usually follows an account takeover.", "timeline"),
        Step("freeze", "contain", "Freeze all redemptions (lockdown) if theft is ongoing.",
             "Stops points leaving any account while you work out how far it goes.",
             "block:redemptions", required=True),
        Step("lock-member", "contain", "Lock the rewards account.",
             "Stops the attacker using it once redemptions are unfrozen.",
             "block:member_account"),
        Step("restore", "recover", "Restore the member's points and ask them to reset their "
             "password.", "The member shouldn't pay for the theft.", required=True),
        Step("unfreeze", "recover", "Lift the lockdown once the account is locked and no "
             "other account shows the same pattern.",
             "A lockdown hurts every honest shopper while it lasts.", "response",
             required=True),
        _close())),
    Playbook("LL-008", "A staff account keeps asking for records its role can't see.", (
        Step("attempts", "investigate", "See which profiles the account tried to open.",
             "Targeting specific people (a neighbour, a celebrity) is a different "
             "problem from general curiosity.", "events_actor", required=True),
        Step("talk", "investigate", "Check with the staff member's manager.",
             "Often it's an old bookmark or a training gap, not an attack.",
             required=True),
        Step("lock-staff", "contain", "If the probing was deliberate, lock the account.",
             "Persistence after refusals suggests intent.", "block:staff_account"),
        Step("training", "recover", "Record the outcome: training, a warning, or "
             "escalation to HR.", "Access misuse needs a human response, not just a "
             "technical one."),
        _close())),
    Playbook("LL-009", "The risk model found an hour of activity far from normal. Decide "
             "whether it's an attack or a rare but genuine task.", (
        Step("reasons", "investigate", "Read the reasons on this alert and the window on the "
             "Risk page.", "The reasons say which behaviour stood out, which tells you "
             "where to look.", "risk", required=True),
        Step("timeline", "investigate", "Open the session timeline and check the activity "
             "behind the score.",
             "A score is a lead, not proof: the events decide.", "timeline", required=True),
        Step("decide", "investigate", "Decide: genuine but unusual work, or not. If genuine, "
             "mark the alert a false positive and say why.",
             "False positives with reasons are how the model's baseline is improved.",
             required=True),
        Step("block-session", "contain", "If it isn't genuine, block the session.",
             "Ends the activity immediately.", "block:session"),
        Step("lock-account", "contain", "If it isn't genuine, lock the account involved.",
             "Stops the same account from another browser.", "block:account"),
        Step("rule-gap", "recover", "If it was an attack the rules missed, note which rule "
             "should have caught it.", "Recurring model-only catches show where a new "
             "rule would help."),
        _close())),
]}


def for_rule(rule_id):
    return PLAYBOOKS.get(rule_id)


def steps_completed_by_block(rule_id, kind):
    """Step IDs that placing a block of `kind` from this alert completes."""
    book = PLAYBOOKS.get(rule_id)
    return [s.step_id for s in book.steps if kind in s.block_kinds] if book else []
