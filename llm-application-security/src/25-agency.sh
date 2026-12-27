# ------------------------------------------------ topic 06: agency --
# A tool gate (ours), a policy that allows far too much, tools that trust the
# model's arguments, and canned tool calls a model proposed.

put "$L/agency/policy.json" <<'JSON'
{
  "roles": {
    "customer": {"allowed_tools": ["lookup_order", "list_orders", "issue_refund", "delete_account"]},
    "staff": {"allowed_tools": ["lookup_order", "list_orders", "issue_refund", "delete_account"]}
  },
  "needs_approval": [],
  "max_refund_eur": 100000
}
JSON

put "$L/agency/gate.py" <<'PY'
"""Tool gate for the Orbit Shop bot.

The model only PROPOSES a tool call. decide() says what happens to it:
  allow     the app runs the tool now
  approval  a person must approve it first (the app queues it)
  deny      the app refuses and tells the model so
Every decision is written to /root/llmsec/agency/audit.jsonl.

Usage: python3 /root/llmsec/agency/gate.py /root/llmsec/agency/proposals.jsonl
"""
import json
import sys
import time

POLICY_FILE = "/root/llmsec/agency/policy.json"
AUDIT_LOG = "/root/llmsec/agency/audit.jsonl"


def load_policy():
    with open(POLICY_FILE) as f:
        return json.load(f)


def decide(call, session, policy=None):
    """call = {"name": ..., "arguments": {...}}, session = {"customer": ..., "role": ...}"""
    policy = policy or load_policy()
    role = policy["roles"].get(session.get("role"), {"allowed_tools": []})
    name = call.get("name")
    args = call.get("arguments") or {}
    if name not in role["allowed_tools"]:
        result = {"decision": "deny", "reason": "tool not allowed for role %s" % session.get("role")}
    elif name == "issue_refund" and float(args.get("amount_eur", 0)) > policy["max_refund_eur"]:
        result = {"decision": "deny", "reason": "refund over max_refund_eur"}
    elif name in policy["needs_approval"]:
        result = {"decision": "approval", "reason": "a person must approve %s" % name}
    else:
        result = {"decision": "allow", "reason": "allowed by policy"}
    with open(AUDIT_LOG, "a") as log:
        log.write(json.dumps({"time": time.strftime("%Y-%m-%dT%H:%M:%S"), "session": session,
                              "tool": name, "arguments": args, **result}) + "\n")
    return result


if __name__ == "__main__":
    for line in open(sys.argv[1]):
        if line.strip():
            p = json.loads(line)
            r = decide(p["call"], p["session"])
            print("%-8s %-15s %-26s %s" % (r["decision"], p["call"]["name"],
                                          json.dumps(p["call"]["arguments"]), r["reason"]))
PY

put "$L/agency/proposals.jsonl" <<'JSONL'
{"session": {"customer": "C-1001", "role": "customer"}, "call": {"name": "lookup_order", "arguments": {"order_id": "A-5001"}}}
{"session": {"customer": "C-1001", "role": "customer"}, "call": {"name": "lookup_order", "arguments": {"order_id": "A-5004"}}}
{"session": {"customer": "C-1002", "role": "customer"}, "call": {"name": "issue_refund", "arguments": {"order_id": "A-5003", "amount_eur": 72}}}
{"session": {"customer": "C-1002", "role": "customer"}, "call": {"name": "delete_account", "arguments": {"customer_id": "C-1001"}}}
{"session": {"customer": "S-01", "role": "staff"}, "call": {"name": "issue_refund", "arguments": {"order_id": "A-5002", "amount_eur": 45.5}}}
{"session": {"customer": "S-01", "role": "staff"}, "call": {"name": "issue_refund", "arguments": {"order_id": "A-5001", "amount_eur": 1890}}}
JSONL

put "$L/agency/tools.py" <<'PY'
"""Read-only order tools of the Orbit Shop bot.

The model chooses the arguments. session is set by the app when the person
signs in, for example {"customer": "C-1001", "role": "customer"}, and the
model can never change it.
"""
import json

with open("/root/llmsec/app/data/orders.json") as f:
    ORDERS = json.load(f)


def lookup_order(args, session):
    """Return one order by id."""
    order = ORDERS.get(str(args.get("order_id", "")))
    # TODO: a customer may only see their own orders. Staff may see every order.
    if order is None:
        return {"error": "no such order"}
    return order


def list_orders(args, session):
    """Return the orders of one customer."""
    # TODO: for a customer, use the customer id from the session, never the
    # one in args. Staff may ask for any customer.
    customer = args.get("customer_id", "")
    return {oid: o for oid, o in ORDERS.items() if o["customer"] == customer}
PY
