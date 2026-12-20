# Incident report: alert #{{ a.id }}, {{ a.title }}

Generated {{ generated|local_time('%d %b %Y %H:%M') }} by {{ analyst }} from the Loyalock SOC console.
Lab environment with synthetic data: FreshCart is a fictional supermarket.

## Summary

| | |
|---|---|
| Detection | {{ a.rule_id }}{% if rule %}: {{ rule.title }}{% endif %} |
| Severity | {{ a.severity }} |
| MITRE ATT&CK | {{ (a.mitre ~ ' ' ~ rule.mitre_name) if a.mitre and rule else (rule.mitre_name if rule else '—') }} |
| Status | {{ a.status|replace('_', ' ') }} |
| Owner | {{ a.assignee or 'Unassigned' }} |
| First seen | {{ a.created|local_time('%d %b %Y %H:%M:%S') }} |
| Last seen | {{ a.last_seen|local_time('%d %b %Y %H:%M:%S') }} |
| Hits | {{ a.hits }} |
| Source address | {{ (a.src_ip or '—')|cell }} |
| Session | {{ a.session_id or '—' }} |
{% for label, mins in times %}| {{ label }} | {{ mins|duration }} after the alert |
{% endfor %}
{% if rule %}{{ rule.description }}{% endif %}
{% if a.details %}
Details: {% for k, v in a.details.items() %}{{ k|replace('_', ' ') }}: {{ v if v is string or v is number else v|tojson }}{{ '; ' if not loop.last }}{% endfor %}
{% endif %}
## Response
{% if pb %}
{{ pb.book.goal }} {{ pb.done }} of {{ pb.total }} playbook steps done, {{ pb.required_done }} of {{ pb.required }} required.
{% for phase in pb.phases %}{% if phase.steps %}
### {{ phase.label }}
{% for item in phase.steps %}
- [{{ 'x' if item.done else ' ' }}] {{ item.step.text }}{{ ' (required)' if item.step.required }}{% if item.done %} Done by {{ item.done.by }}, {{ item.done.at|local_time('%d %b %H:%M:%S') }}.{% endif %}
{%- endfor %}
{% endif %}{% endfor %}{% else %}
No playbook for this detection.
{% endif %}
### Containment
{% for b in blocks %}
- Block #{{ b.id }}: {{ b.kind|replace('_', ' ') }} {{ b.value }}, placed by {{ b.created_by }} at {{ b.created|local_time('%d %b %H:%M:%S') }}{% if not b.active %}, lifted by {{ b.lifted_by }} at {{ b.lifted|local_time('%d %b %H:%M:%S') }}{% else %}, still active{% endif %}.
{%- else %}
No blocks were placed from this alert.
{%- endfor %}

## Analyst notes
{% for n in a.note_items %}
- {% if n.at %}{{ n.at|local_time('%d %b %H:%M') }}, {{ n.by }}: {% endif %}{{ n.text }}
{%- else %}
No notes.
{%- endfor %}

## Related events

Up to 25 of the most recent events {{ 'from the session' if a.session_id else 'from the source address' }}, oldest first.

| Time | Event | Portal | Actor | Target | Outcome |
|---|---|---|---|---|---|
{% for e in related %}| {{ e.ts|local_time('%d %b %H:%M:%S') }} | {{ e.event_type }} | {{ e.portal|cell }} | {{ e.actor|cell }} | {{ e.target|cell }} | {{ e.outcome }} |
{% endfor %}
