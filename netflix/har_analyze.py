#!/usr/bin/env python3
"""HAR analyzer for Netflix signup capture (Firefox HAR 1.2).

Stdlib only. Read-only: never mutates the HAR.

Usage:
  python3 har_analyze.py HAR [command] [options]

Commands:
  summary                 Overall stats + top hosts + timeline (default)
  endpoints               Deduplicated endpoint table (method/status/count/size)
  graphql                 GraphQL operations, variables shape, response keys
  flow                    Reconstruct signup flow (CLCS screens, feedback nodes, fields)
  search QUERY            Regex search across request/response bodies + URLs
  dump ID                 Dump a single entry by index (full headers/body, truncated)
  sensitive               Scan for emails, JWTs, tokens, keys, card-like values

Options:
  --host SUBSTR           Filter entries by URL substring
  --method M              GET|POST|...
  --status CODE           e.g. 200
  --min-status N          e.g. 400 (only errors)
  --limit N               Max rows / hits (default 60)
  --max-body N            Bytes of body text to print (default 2000)
  --json OUT              Write a machine-readable report
  --no-redact             Do not mask sensitive values in output
  --entries               Include entry index in tables
"""

import json
import re
import sys
import argparse
from collections import Counter, defaultdict
from urllib.parse import urlparse

SENSITIVE_PATTERNS = {
    "email": re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
    "jwt": re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*"),
    "bearer": re.compile(r"(?i)bearer\s+[A-Za-z0-9._~+/=-]{12,}"),
    "api_key": re.compile(r"(?i)(?:api[_-]?key|apikey|secret|token|password|passwd)[\"']?\s*[:=]\s*[\"']([A-Za-z0-9._~+/=-]{8,})"),
    "card_like": re.compile(r"\b(?:\d[ -]?){13,19}\b"),
    "uuid": re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b"),
}


def load_har(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        return json.load(f)["log"]


def redact(value, enabled=True):
    if not enabled or not value:
        return value
    s = str(value)
    if len(s) <= 4:
        return "***"
    return s[:2] + "…" + s[-2:] if len(s) > 8 else "***"


def entry_body(e, side):
    """Return body text for request/response, or ''."""
    node = e["request"] if side == "req" else e["response"]
    if side == "req":
        pd = node.get("postData") or {}
        return pd.get("text") or ""
    c = node.get("content") or {}
    return c.get("text") or ""


def entry_meta(e):
    req, resp = e["request"], e["response"]
    url = req["url"]
    u = urlparse(url)
    return {
        "host": u.netloc,
        "path": u.path,
        "method": req.get("method", ""),
        "status": resp.get("status", 0),
        "mime": (resp.get("content") or {}).get("mimeType", ""),
        "req_len": len(entry_body(e, "req")),
        "resp_len": int((resp.get("content") or {}).get("size") or 0),
        "time": e.get("time", 0),
        "started": e.get("startedDateTime", ""),
    }


def parse_graphql(text):
    """Best-effort GraphQL operation metadata from a JSON body."""
    try:
        body = json.loads(text)
    except Exception:
        return None
    if not isinstance(body, dict) or "operationName" not in body:
        return None
    op = body.get("operationName")
    variables = body.get("variables") or {}
    ext = body.get("extensions") or {}
    pq = ext.get("persistedQuery") or {}
    return {
        "operation": op,
        "persisted": bool(pq.get("id")),
        "pq_id": pq.get("id"),
        "var_keys": sorted(variables.keys()),
        "query": body.get("query"),
    }


def filter_entries(entries, args):
    out = []
    for i, e in enumerate(entries):
        m = entry_meta(e)
        if args.host and args.host not in e["request"]["url"]:
            continue
        if args.method and m["method"].upper() != args.method.upper():
            continue
        if args.status is not None and m["status"] != args.status:
            continue
        if args.min_status is not None and m["status"] < args.min_status:
            continue
        out.append((i, e, m))
    return out


def cmd_summary(log, args, report):
    entries = log.get("entries", [])
    filtered = filter_entries(entries, args)
    hosts = Counter()
    methods = Counter()
    statuses = Counter()
    for _, _, m in filtered:
        hosts[m["host"]] += 1
        methods[m["method"]] += 1
        statuses[m["status"]] += 1

    print(f"Pages: {len(log.get('pages', []))} | Entries: {len(entries)} | Filtered: {len(filtered)}")
    for pg in log.get("pages", []):
        print(f"  page={pg.get('id')} title={pg.get('title')} started={pg.get('startedDateTime')}")
        print(f"  timings={pg.get('pageTimings')}")
    print(f"\nMethods: {dict(methods)}")
    print(f"Statuses: {dict(statuses.most_common())}")
    print(f"Hosts ({len(hosts)}):")
    for h, c in hosts.most_common(args.limit):
        print(f"  {c:5}  {h}")
    # timeline span
    started = sorted(e.get("startedDateTime", "") for _, e, _ in filtered if e.get("startedDateTime"))
    if started:
        print(f"\nTimeline: {started[0]} -> {started[-1]}")
    report["summary"] = {
        "entries": len(entries),
        "filtered": len(filtered),
        "methods": dict(methods),
        "statuses": {str(k): v for k, v in statuses.items()},
        "hosts": dict(hosts),
    }


def cmd_endpoints(log, args, report):
    entries = log.get("entries", [])
    groups = defaultdict(lambda: {"count": 0, "status": Counter(), "mime": set(), "idx": [], "rlen": 0})
    for i, e, m in filter_entries(entries, args):
        key = (m["method"], m["host"] + m["path"])
        g = groups[key]
        g["count"] += 1
        g["status"][m["status"]] += 1
        g["mime"].add(m["mime"])
        g["idx"].append(i)
        g["rlen"] = max(g["rlen"], m["resp_len"])

    rows = sorted(groups.items(), key=lambda kv: (-kv[1]["count"], kv[0]))
    print(f"{'METHOD':7} {'CNT':>4} {'STATUS':14} {'MAX_RESP':>9}  ENDPOINT")
    for (method, ep), g in rows[: args.limit]:
        st = ",".join(f"{k}×{v}" for k, v in sorted(g["status"].items()))
        print(f"{method:7} {g['count']:4} {st:14} {g['rlen']:9}  {ep}")
    report["endpoints"] = [
        {"method": k[0], "endpoint": k[1], "count": g["count"],
         "statuses": {str(s): c for s, c in g["status"].items()},
         "mime": sorted(g["mime"]), "max_resp_size": g["rlen"], "entries": g["idx"]}
        for k, g in rows
    ]


def cmd_graphql(log, args, report):
    entries = log.get("entries", [])
    ops = []
    for i, e, m in filter_entries(entries, args):
        if "graphql" not in e["request"]["url"]:
            continue
        info = parse_graphql(entry_body(e, "req"))
        if not info:
            continue
        resp_top = None
        rt = entry_body(e, "resp")
        try:
            rj = json.loads(rt)
            if isinstance(rj, dict):
                resp_top = list((rj.get("data") or {}).keys()) or list(rj.keys())
                if isinstance(rj.get("errors"), list):
                    resp_top = (resp_top or []) + ["!errors"]
        except Exception:
            pass
        ops.append({
            "idx": i, "status": m["status"], "operation": info["operation"],
            "persisted": info["persisted"], "pq_id": info["pq_id"],
            "var_keys": info["var_keys"], "req_len": m["req_len"],
            "resp_len": m["resp_len"], "resp_ok": resp_top,
            "time_ms": round(m["time"] or 0, 1),
        })
    print(f"{'IDX':>4} {'OP':26} {'ST':>3} {'REQ':>5} {'RESP':>6} {'MS':>7}  VAR_KEYS / RESP_KEYS")
    for o in ops[: args.limit]:
        vk = ",".join(o["var_keys"])[:48]
        rk = ",".join(o["resp_ok"] or [])[:48]
        print(f"{o['idx']:4} {o['operation']:26} {o['status']:3} {o['req_len']:5} {o['resp_len']:6} {o['time_ms']:7}  {vk} | {rk}")
    report["graphql"] = ops


def cmd_flow(log, args, report):
    """Reconstruct the signup flow sequence."""
    entries = log.get("entries", [])
    steps = []
    for i, e, m in filter_entries(entries, args):
        if "graphql" not in e["request"]["url"]:
            continue
        req_txt = entry_body(e, "req")
        info = parse_graphql(req_txt)
        if not info:
            continue
        step = {"idx": i, "operation": info["operation"], "fields": [], "nodes": [], "feedback": [], "screens": []}
        # input field names (e.g. CLCSWebInitSignup / CLCSScreenUpdate)
        try:
            body = json.loads(req_txt)
            vars_ = body.get("variables") or {}
            for f in vars_.get("inputFields", []) or []:
                step["fields"].append(f.get("name"))
        except Exception:
            pass
        # feedback nodes
        for node in re.findall(r'userJourneyNode\\?"\s*:\s*\\?"([^"\\]+)', req_txt):
            step["feedback"].append(node)
        # response: screen/typename names
        rt = entry_body(e, "resp")
        try:
            rj = json.loads(rt)
            d = rj.get("data") or {}

            def walk(obj):
                if isinstance(obj, dict):
                    t = obj.get("__typename")
                    if t and "Screen" in str(t):
                        step["screens"].append(str(t))
                    for v in obj.values():
                        walk(v)
                elif isinstance(obj, list):
                    for v in obj:
                        walk(v)

            walk(d)
            loc = (d.get("clcsWebInitSignup") or {}).get("location")
            if loc:
                step["location"] = loc
            # capture named screens / plateaus
            txt = json.dumps(d)
            for m2 in re.findall(r'"(?:plateau|screenName|journeyNode|nodeName)"\s*:\s*"([^"]+)"', txt):
                step["screens"].append(m2)
            for m2 in re.findall(r'"(PLAN_SELECTION|SIGNUP|REGISTRATION|PAYMENT[A-Z_]*|WELCOME|TITLE[A-Z_]*)"', txt):
                step["screens"].append(m2)
        except Exception:
            pass
        step["fields"] = sorted(set(f for f in step["fields"] if f))
        step["feedback"] = sorted(set(step["feedback"]))
        step["screens"] = sorted(set(step["screens"]))
        steps.append(step)

    for st in steps:
        bits = [f"#{st['idx']} {st['operation']}"]
        if st.get("location"):
            bits.append(f"loc={st['location']}")
        if st["fields"]:
            bits.append("fields=" + ",".join(st["fields"]))
        if st["feedback"]:
            bits.append("node=" + ",".join(st["feedback"]))
        if st["screens"]:
            bits.append("screens=" + ",".join(st["screens"][:8]))
        print(" | ".join(bits))
    report["flow"] = steps


def cmd_search(log, args, report):
    if not args.query:
        print("search needs a regex query", file=sys.stderr)
        return 2
    rx = re.compile(args.query, re.IGNORECASE)
    hits = []
    for i, e, m in filter_entries(log.get("entries", []), args):
        for side in ("req", "resp"):
            txt = entry_body(e, side)
            if not txt:
                continue
            for mt in rx.finditer(txt):
                s = max(0, mt.start() - 80)
                ctx = txt[s: mt.end() + 80].replace("\n", "\\n").replace("\r", "")
                hits.append({"idx": i, "side": side, "endpoint": m["method"] + " " + e["request"]["url"][:120],
                             "match": mt.group(0), "context": ctx})
                break  # one hit per body is enough to locate
    for h in hits[: args.limit]:
        print(f"#{h['idx']} [{h['side']}] {h['endpoint']}\n    -> {h['context'][:260]}")
    print(f"\n{len(hits)} matching bodies (showing {min(len(hits), args.limit)}).")
    report["search"] = {"query": args.query, "hits": hits}


def cmd_dump(log, args, report):
    idx = args.dump if args.dump is not None else (int(args.query) if args.query and args.query.isdigit() else None)
    if idx is None:
        print("dump needs an entry index: dump <ID> or dump --dump <ID>", file=sys.stderr)
        return 2
    entries = log.get("entries", [])
    if not (0 <= idx < len(entries)):
        print(f"index out of range (0..{len(entries)-1})", file=sys.stderr)
        return 2
    e = entries[idx]
    args.dump = idx
    m = entry_meta(e)
    print(f"#{args.dump} {m['method']} {e['request']['url']}")
    print(f"status={m['status']} mime={m['mime']} time_ms={round(m['time'] or 0,1)} started={m['started']}")
    print("\n-- REQUEST HEADERS --")
    for h in e["request"].get("headers", []):
        val = h.get("value", "")
        if h.get("name", "").lower() in ("cookie", "authorization", "set-cookie") and not args.no_redact:
            val = redact(val, True)
        print(f"  {h.get('name')}: {val}")
    print("\n-- REQUEST COOKIES --")
    for c in e["request"].get("cookies", []):
        print(f"  {c.get('name')}={redact(c.get('value'), not args.no_redact)}")
    rt = entry_body(e, "req")
    if rt:
        print(f"\n-- REQUEST BODY ({len(rt)} chars) --")
        print(rt[: args.max_body])
    print("\n-- RESPONSE HEADERS --")
    for h in e["response"].get("headers", []):
        val = h.get("value", "")
        if h.get("name", "").lower() in ("set-cookie",) and not args.no_redact:
            val = redact(val, True)
        print(f"  {h.get('name')}: {val}")
    st = entry_body(e, "resp")
    if st:
        print(f"\n-- RESPONSE BODY ({len(st)} chars) --")
        print(st[: args.max_body])
    report["dump"] = {"index": args.dump, "meta": m}


def cmd_sensitive(log, args, report):
    entries = log.get("entries", [])
    found = defaultdict(list)
    for i, e, m in filter_entries(entries, args):
        for side in ("req", "resp"):
            txt = entry_body(e, side)
            if not txt:
                continue
            # also scan headers for cookies/auth
            parts = [txt]
            if side == "req":
                for h in e["request"].get("headers", []):
                    if h.get("name", "").lower() in ("cookie", "authorization", "x-netflix.request.id"):
                        parts.append(f"{h['name']}: {h.get('value','')}")
            for p in parts:
                for kind, rx in SENSITIVE_PATTERNS.items():
                    for mt in rx.finditer(p):
                        v = mt.group(1) if mt.groups() else mt.group(0)
                        found[kind].append({
                            "idx": i, "side": side, "endpoint": e["request"]["url"][:100],
                            "value": v if args.no_redact else redact(v),
                        })
    for kind, items in found.items():
        uniq = []
        seen = set()
        for it in items:
            if it["value"] in seen:
                continue
            seen.add(it["value"])
            uniq.append(it)
        print(f"\n== {kind}: {len(uniq)} unique ==")
        for it in uniq[: args.limit]:
            print(f"  #{it['idx']} [{it['side']}] {it['value'][:80]}  @ {it['endpoint']}")
    report["sensitive"] = {k: v[:200] for k, v in found.items()}


COMMANDS = {
    "summary": cmd_summary,
    "endpoints": cmd_endpoints,
    "graphql": cmd_graphql,
    "flow": cmd_flow,
    "search": cmd_search,
    "dump": cmd_dump,
    "sensitive": cmd_sensitive,
}


def main(argv=None):
    p = argparse.ArgumentParser(description="Analyze Netflix signup HAR file")
    p.add_argument("har", help="path to HAR/JSON file")
    p.add_argument("command", nargs="?", default="summary", choices=list(COMMANDS))
    p.add_argument("query", nargs="?", help="regex for search")
    p.add_argument("--dump", type=int, metavar="ID", help="entry index for dump")
    p.add_argument("--host", help="URL substring filter")
    p.add_argument("--method", help="HTTP method filter")
    p.add_argument("--status", type=int, help="exact status filter")
    p.add_argument("--min-status", type=int, help="min status filter")
    p.add_argument("--limit", type=int, default=60)
    p.add_argument("--max-body", type=int, default=2000)
    p.add_argument("--json", dest="json_out", metavar="OUT")
    p.add_argument("--no-redact", action="store_true")
    args = p.parse_args(argv)

    log = load_har(args.har)
    report = {"source": args.har, "command": args.command}
    rc = COMMANDS[args.command](log, args, report) or 0
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, ensure_ascii=False)
        print(f"\n[json] written to {args.json_out}")
    return rc


if __name__ == "__main__":
    sys.exit(main())
