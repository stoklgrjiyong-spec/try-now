#!/usr/bin/env python3
"""Netflix signup flow driver built from the captured HAR.

The HAR records a GraphQL 'CLCS' state-machine flow:
  MembershipStatus -> CLCSWebInitSignup -> CLCSScreenUpdate* (with
  AleProvision / CLCSPreloadScreens / CLCSSendFeedback / AleProvisionMopEncryption).

Each CLCS screen response carries:
  * screen.serverState                       -> `serverState` of the next call
  * <button>.requestScreenUpdate_...         -> `serverScreenUpdate` of the next call
  * <button>.requestScreenUpdate_preload     -> preload state for later screens
  * effect.pollForScreenUpdate_serverScreenUpdate -> continuation after an effect

This driver reconstructs the chain from the HAR, then can:
  plan   print the flow + dependency graph (no network)
  dry    build every HTTP request from the HAR (no network)
  live   execute the flow sequentially with live response chaining

Stdlib only.

Usage:
  python3 netflix_flow.py HAR plan
  python3 netflix_flow.py HAR dry [--max-body 600]
  python3 netflix_flow.py HAR live [--delay 1.0] [--timeout 20] [--out captures]
                                      [--save-cookies cookies.json] [--stop-at-op NAME]
                                      [--base-url https://www.netflix.com]
"""

import json
import sys
import time
import gzip
import zlib
import ssl
import socket
import random
import string
import uuid
import argparse
import http.client
from pathlib import Path
from urllib.parse import urlparse

HOP_HEADERS = {
    "host", "content-length", "cookie", "accept-encoding", "connection",
    "te", "transfer-encoding", "upgrade", "keep-alive", "proxy-connection",
}


def load_har(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        return json.load(f)["log"]


def is_graphql(e):
    return "/graphql" in e.get("request", {}).get("url", "") and e["request"].get("method") == "POST"


def req_json(e):
    try:
        return json.loads(e["request"]["postData"]["text"])
    except Exception:
        return None


def resp_json(e):
    try:
        return json.loads(e["response"]["content"].get("text") or "")
    except Exception:
        return None


def find_paths(obj, needle, path=""):
    """Return JSON paths where string == needle."""
    out = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, str) and v == needle:
                out.append(f"{path}.{k}" if path else k)
            elif isinstance(v, (dict, list)):
                out.extend(find_paths(v, needle, f"{path}.{k}" if path else k))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            if isinstance(v, str) and v == needle:
                out.append(f"{path}[{i}]")
            elif isinstance(v, (dict, list)):
                out.extend(find_paths(v, needle, f"{path}[{i}]"))
    return out


def get_path(obj, path):
    """Resolve a dotted JSON path like 'data.result.screen.serverState'."""
    cur = obj
    for part in path.replace("[", ".[").split("."):
        if not part:
            continue
        if part.startswith("[") and part.endswith("]"):
            cur = cur[int(part[1:-1])]
        else:
            cur = cur[part]
    return cur


def walk_trigger_nodes(obj, path=""):
    """Yield (path, node) for every CLCSRequestScreenUpdate-like dict."""
    if isinstance(obj, dict):
        if "requestScreenUpdate_serverScreenUpdate" in obj:
            yield path, obj
        for k, v in obj.items():
            if isinstance(v, (dict, list)):
                yield from walk_trigger_nodes(v, f"{path}.{k}" if path else k)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            if isinstance(v, (dict, list)):
                yield from walk_trigger_nodes(v, f"{path}[{i}]")


def walk_effect_nodes(obj, path=""):
    if isinstance(obj, dict):
        if "pollForScreenUpdate_serverScreenUpdate" in obj:
            yield path, obj
        for k, v in obj.items():
            if isinstance(v, (dict, list)):
                yield from walk_effect_nodes(v, f"{path}.{k}" if path else k)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            if isinstance(v, (dict, list)):
                yield from walk_effect_nodes(v, f"{path}[{i}]")


def node_command(har_resp_json, path):
    """loggingCommand/testId of the trigger node at path (HAR side)."""
    try:
        node = get_path(har_resp_json, path)
    except Exception:
        return None, None
    cmd = None
    # the trigger node itself carries loggingCommand
    if isinstance(node, dict):
        cmd = node.get("loggingCommand") or node.get("effectType")
    return cmd, None


def extract_step_info(idx, e, all_entries):
    body = req_json(e)
    if not body:
        return None
    op = body.get("operationName")
    variables = body.get("variables") or {}
    resp_j = resp_json(e)
    info = {
        "idx": idx,
        "operation": op,
        "persisted_id": ((body.get("extensions") or {}).get("persistedQuery") or {}).get("id"),
        "variables": variables,
        "input_fields": [f.get("name") for f in (variables.get("inputFields") or [])],
        "dep": {},          # variables sourced from earlier responses: name -> {from, path, command}
        "resp_size": len(e["response"]["content"].get("text") or ""),
        "status": e["response"].get("status"),
        "note": None,
    }
    if resp_j is None:
        return info

    # look backwards for the origin of state variables
    for var_name in ("serverState", "serverScreenUpdate"):
        val = variables.get(var_name)
        if not val:
            continue
        for j in range(idx - 1, -1, -1):
            pj = resp_json(all_entries[j])
            if pj is None:
                continue
            paths = find_paths(pj, val)
            if paths:
                cmd, _ = node_command(pj, paths[0]) if var_name == "serverScreenUpdate" else (None, None)
                info["dep"][var_name] = {"from": j, "path": paths[0], "command": cmd}
                break
    if "serverStates" in variables and variables["serverStates"]:
        val = variables["serverStates"][0]
        for j in range(idx - 1, -1, -1):
            pj = resp_json(all_entries[j])
            if pj is None:
                continue
            paths = find_paths(pj, val)
            if paths:
                info["dep"]["serverStates"] = {"from": j, "path": paths[0]}
                break

    # field-level crypto notes
    enc = []
    for f in (variables.get("inputFields") or []):
        v = f.get("value") or {}
        if "encryptedStringValue" in v:
            enc.append(f.get("name"))
    if enc:
        info["note"] = "encrypted fields tied to AleProvision key: " + ",".join(enc)
    if "encryptedCard" in info["input_fields"]:
        info["note"] = (info["note"] + "; " if info["note"] else "") + "card data (JWE) in encryptedCard"
    return info


def build_flow(log):
    entries = log.get("entries", [])
    steps = []
    for i, e in enumerate(entries):
        if is_graphql(e):
            info = extract_step_info(i, e, entries)
            if info:
                steps.append(info)
    return steps, entries


# ---------------------------------------------------------------- session ----

class Session:
    def __init__(self, entries, base_url="https://www.netflix.com"):
        self.base_url = base_url.rstrip("/")
        self.cookies = {}
        self.template_headers = {}
        self.log = []
        for e in entries:
            u = e["request"].get("url", "")
            if "www.netflix.com" in u and e["request"].get("cookies"):
                for c in e["request"]["cookies"]:
                    self.cookies.setdefault(c.get("name"), c.get("value"))
                if e["request"].get("headers") and not self.template_headers:
                    self.template_headers = {
                        h["name"]: h["value"] for h in e["request"]["headers"]
                        if h["name"].lower() not in HOP_HEADERS
                    }
        self.ctx = {}

    def _cookie_header(self):
        return "; ".join(f"{k}={v}" for k, v in self.cookies.items() if v is not None)

    def _absorb_cookies(self, headers):
        # headers is list of (name, value)
        for name, val in headers:
            if name.lower() != "set-cookie":
                continue
            first = val.split(";", 1)[0]
            if "=" in first:
                k, v = first.split("=", 1)
                self.cookies[k.strip()] = v.strip()

    def request(self, op, body_obj, timeout=20):
        url = self.base_url + "/graphql"
        parsed = urlparse(url)
        body = json.dumps(body_obj, separators=(",", ":")).encode()
        headers = dict(self.template_headers)
        headers["Content-Type"] = "application/json"
        headers["Accept"] = "*/*"
        headers["Accept-Encoding"] = "gzip, deflate"
        headers["Origin"] = f"{parsed.scheme}://{parsed.netloc}"
        headers["Referer"] = f"{parsed.scheme}://{parsed.netloc}/id-en/"
        headers["x-netflix.context.operation-name"] = op
        headers["x-netflix.request.id"] = uuid.uuid4().hex
        headers["x-netflix.request.attempt"] = "1"
        headers["Content-Length"] = str(len(body))
        ck = self._cookie_header()
        if ck:
            headers["Cookie"] = ck

        if parsed.scheme == "https":
            conn = http.client.HTTPSConnection(parsed.hostname, parsed.port or 443,
                                               timeout=timeout, context=ssl.create_default_context())
        else:
            conn = http.client.HTTPConnection(parsed.hostname, parsed.port or 80, timeout=timeout)
        conn.request("POST", parsed.path, body=body, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        resp_headers = resp.getheaders()
        conn.close()
        enc = dict((k.lower(), v) for k, v in resp_headers).get("content-encoding", "")
        if enc == "gzip":
            raw = gzip.decompress(raw)
        elif enc == "deflate":
            raw = zlib.decompress(raw)
        self._absorb_cookies(resp_headers)
        return resp.status, resp_headers, raw


def choose_trigger_path(live_resp, har_dep, har_resp):
    """Resolve serverScreenUpdate from live response using HAR path or command match."""
    if not har_dep:
        return None, None
    path = har_dep.get("path")
    # 1) same JSON path as HAR
    if path:
        try:
            v = get_path(live_resp, path)
            if isinstance(v, str) and v:
                return v, path
        except Exception:
            pass
    # 2) match by loggingCommand among trigger nodes
    cmd = har_dep.get("command")
    if cmd:
        for p, node in walk_trigger_nodes(live_resp):
            if node.get("loggingCommand") == cmd:
                return node.get("requestScreenUpdate_serverScreenUpdate"), p
    # 3) effect poll node
    for p, node in walk_effect_nodes(live_resp):
        if node.get("pollForScreenUpdate_serverScreenUpdate"):
            return node["pollForScreenUpdate_serverScreenUpdate"], p
    # 4) first trigger available
    for p, node in walk_trigger_nodes(live_resp):
        return node.get("requestScreenUpdate_serverScreenUpdate"), p
    return None, None


def extract_live_state(resp_json_obj, var_name, dep):
    """Get a variable value out of a live response pj using HAR dep path."""
    path = (dep or {}).get("path")
    if not path:
        return None
    try:
        v = get_path(resp_json_obj, path)
        if isinstance(v, str):
            return v
    except Exception:
        pass
    # for serverScreenUpdate the value sits in a sibling; search trigger nodes
    return None


def cmd_plan(log, args):
    steps, entries = build_flow(log)
    print(f"{len(steps)} GraphQL steps in HAR")
    print(f"{'IDX':>4}  {'OPERATION':26} {'STATUS':>6}  DETAILS")
    for s in steps:
        bits = []
        if s["input_fields"]:
            bits.append("fields=" + ",".join(f for f in s["input_fields"] if f))
        for var, d in s["dep"].items():
            cmd = f" [{d['command']}]" if d.get("command") else ""
            bits.append(f"{var}<-#{d['from']}{cmd}")
        if s["persisted_id"]:
            bits.append("pq=" + s["persisted_id"][:8])
        if s["note"]:
            bits.append("note=" + s["note"])
        print(f"{s['idx']:4}  {s['operation']:26} {str(s['status']):>6}  " + " | ".join(bits))
    print("\nChain summary:")
    for s in steps:
        deps = ", ".join(f"{k} from #{v['from']} ({v['path']})" for k, v in s["dep"].items())
        print(f"  #{s['idx']:3} {s['operation']:26} <- {deps or '-'}")
    return 0


def cmd_dry(log, args):
    steps, entries = build_flow(log)
    print(f"DRY RUN — {len(steps)} requests, no network")
    for s in steps:
        print(f"\n--- #{s['idx']} {s['operation']} ---")
        body = req_json(entries[s["idx"]])
        vars_ = body.get("variables") or {}
        summary = {}
        for k, v in vars_.items():
            if isinstance(v, str) and len(v) > 80:
                summary[k] = v[:60] + f"...({len(v)} chars)"
            elif isinstance(v, list):
                summary[k] = f"[{len(v)} items]"
            elif isinstance(v, dict):
                summary[k] = f"{{{', '.join(list(v.keys())[:6])}}}"
            else:
                summary[k] = v
        print("  variables:", json.dumps(summary, indent=2).replace("\n", "\n  "))
        if s["input_fields"]:
            print("  inputFields:", ", ".join(s["input_fields"]))
        for var, d in s["dep"].items():
            print(f"  {var} <- response #{d['from']} path={d['path']}")
        if s["note"]:
            print("  NOTE:", s["note"])
    return 0


def cmd_live(log, args):
    steps, entries = build_flow(log)
    session = Session(entries, base_url=args.base_url)
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    live_responses = {}
    last_state = None
    last_screen_response = None
    print(f"LIVE — {len(steps)} steps, base={args.base_url}, delay={args.delay}s")

    for n, s in enumerate(steps):
        if args.stop_at_op and s["operation"] == args.stop_at_op:
            print(f"[stop] reached operation {args.stop_at_op} at step #{s['idx']}")
            break
        body = req_json(entries[s["idx"]])
        vars_ = dict(body.get("variables") or {})

        # --- resolve dynamic state from live responses ---
        for var, dep in s["dep"].items():
            src = live_responses.get(dep["from"])
            if src is None:
                continue
            val = None
            if var == "serverScreenUpdate":
                val, _ = choose_trigger_path(src, dep, None)
            elif var == "serverStates":
                val = extract_live_state(src, var, dep)
                if isinstance(val, str):
                    val = [val]
            else:
                val = extract_live_state(src, var, dep)
            if val is None:
                print(f"  [warn] #{s['idx']} {var}: live source #{dep['from']} path miss, using HAR value")
            else:
                vars_[var] = val

        body["variables"] = vars_
        body["operationName"] = s["operation"]
        t0 = time.time()
        try:
            status, headers, raw = session.request(s["operation"], body, timeout=args.timeout)
        except (socket.timeout, OSError, http.client.HTTPException) as ex:
            print(f"[#{s['idx']}] {s['operation']:26} ERROR {ex}")
            return 2
        elapsed = time.time() - t0
        text = raw.decode("utf-8", "replace")
        try:
            pj = json.loads(text)
        except Exception:
            pj = None
        live_responses[s["idx"]] = pj
        (out_dir / f"{s['idx']:04d}_{s['operation']}.json").write_text(text, encoding="utf-8")
        err = ""
        if isinstance(pj, dict):
            if pj.get("errors"):
                err = " errors=" + json.dumps(pj["errors"])[:200]
            data = pj.get("data") or {}
            err += " data=" + ",".join(data.keys())
        print(f"[#{s['idx']}] {s['operation']:26} -> {status} {len(raw):>6}B {elapsed*1000:6.0f}ms{err}")
        if args.verbose:
            print("    req vars:", {k: (v[:60] + '...' if isinstance(v, str) and len(v) > 60 else v)
                                    for k, v in vars_.items()})
        if n + 1 < len(steps) and args.delay > 0:
            time.sleep(args.delay)

    if args.save_cookies:
        Path(args.save_cookies).write_text(json.dumps(session.cookies, indent=2), encoding="utf-8")
        print(f"cookies saved -> {args.save_cookies}")
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(description="Netflix signup flow driver from HAR")
    p.add_argument("har")
    p.add_argument("mode", nargs="?", default="plan", choices=["plan", "dry", "live"])
    p.add_argument("--base-url", default="https://www.netflix.com")
    p.add_argument("--delay", type=float, default=1.0)
    p.add_argument("--timeout", type=float, default=20.0)
    p.add_argument("--out", default="captures")
    p.add_argument("--save-cookies", metavar="FILE")
    p.add_argument("--stop-at-op", metavar="OPERATION")
    p.add_argument("--verbose", action="store_true")
    args = p.parse_args(argv)
    log = load_har(args.har)
    if args.mode == "plan":
        return cmd_plan(log, args)
    if args.mode == "dry":
        return cmd_dry(log, args)
    return cmd_live(log, args)


if __name__ == "__main__":
    sys.exit(main())
