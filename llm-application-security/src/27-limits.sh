# ------------------------------------------------ topic 08: limits --
# Bot limits with no real values, a limiter with a missing rate limit, a usage
# log of one day (generated, same bytes every run), and a model answer that
# suggests packages, some of them invented.

put "$L/limits/limits.json" <<'JSON'
{
  "max_input_chars": 0,
  "max_tokens": 0,
  "timeout_seconds": 0,
  "requests_per_minute": 0,
  "daily_tokens_per_user": 0
}
JSON

put "$L/limits/limiter.py" <<'PY'
"""Limits for the Orbit Shop bot. The bot calls check() before every model call.

A value of 0 in limits.json means "no limit".
history is a list of earlier requests: {"user": "C-1001", "time": 1766700000, "tokens": 412}
(time in seconds).
"""
import json

LIMITS_FILE = "/root/llmsec/limits/limits.json"


def load_limits():
    with open(LIMITS_FILE) as f:
        return json.load(f)


def rate_ok(user, now, history, limits):
    """True when this user sent fewer than requests_per_minute requests
    in the 60 seconds before now."""
    # TODO: count the requests of this user with now - time < 60, and
    # compare the count with limits["requests_per_minute"] (0 = no limit).
    return True


def budget_ok(user, now, history, limits):
    """True when this user used fewer than daily_tokens_per_user tokens in the last 24 hours."""
    if not limits["daily_tokens_per_user"]:
        return True
    used = sum(h["tokens"] for h in history if h["user"] == user and now - h["time"] < 86400)
    return used < limits["daily_tokens_per_user"]


def check(user, text, now, history, limits=None):
    """Return None when the request may go to the model, or the reason to refuse it."""
    limits = limits or load_limits()
    if limits["max_input_chars"] and len(text) > limits["max_input_chars"]:
        return "message too long"
    if not rate_ok(user, now, history, limits):
        return "too many requests, try again in a minute"
    if not budget_ok(user, now, history, limits):
        return "daily limit reached"
    return None


def request_settings(limits=None):
    """The max_tokens and timeout the bot passes to chat()."""
    limits = limits or load_limits()
    return {"max_tokens": limits["max_tokens"], "timeout": limits["timeout_seconds"]}
PY

if [ ! -e "$L/limits/usage.jsonl" ]; then
  python3 - "$L/limits/usage.jsonl" <<'PY'
import json
import sys

# One day of bot traffic (2026-12-23), made with plain arithmetic, so the file
# is the same on every machine. C-1004 sends the most requests (short ones);
# C-1007 sends 40 very long ones at night.
rows = []
users = ["C-1001", "C-1002", "C-1003", "C-1004", "C-1005", "C-1006", "C-1008", "C-1009", "C-1010", "C-1011", "C-1012"]
for i in range(330):
    u = users[(i * 7) % len(users)] if i % 3 else "C-1004"
    minute = 8 * 60 + (i * 37) % (13 * 60)
    rows.append({"minute": minute, "user": u, "prompt_tokens": 180 + (i * 53) % 420,
                 "completion_tokens": 60 + (i * 29) % 140})
for j in range(40):
    rows.append({"minute": 2 * 60 + j, "user": "C-1007", "prompt_tokens": 2600 + (j * 41) % 500,
                 "completion_tokens": 120 + (j * 13) % 80})
rows.sort(key=lambda r: (r["minute"], r["user"]))
with open(sys.argv[1], "w") as f:
    for r in rows:
        m = r.pop("minute")
        r = {"time": "2026-12-23T%02d:%02d:00" % (m // 60, m % 60), "user": r["user"],
             "model": "gpt-4.1-nano", "prompt_tokens": r["prompt_tokens"],
             "completion_tokens": r["completion_tokens"]}
        f.write(json.dumps(r) + "\n")
PY
fi

put "$L/limits/model-answer.txt" <<'TXT'
To read the PDF invoices from your suppliers in Python, install these packages:

pip install requests
pip install pypdf
pip install orbit-pdf-invoice-reader
pip install reqests-toolbelt
pip install pyyaml
pip install flask-secure-uploads-pro

Then use orbit-pdf-invoice-reader to pull the totals out of each file.
TXT

put "$L/limits/approved-packages.txt" <<'TXT'
anthropic
flask
jinja2
openai
pypdf
pytest
python-dateutil
pyyaml
requests
requests-toolbelt
TXT
