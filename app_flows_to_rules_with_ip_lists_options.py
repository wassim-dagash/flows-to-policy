#!/usr/bin/env python3
"""Build inbound Illumio allow rules for ONE app from its potentially blocked traffic.

  python3 app_flows_to_rules.py --app yelb --env Production

Run it in the folder that holds workloader and pce.yaml. It only runs workloader exports, so it
never changes the PCE. Files go in a folder named after the app. Rules are created disabled.

Traffic with IP addresses is skipped unless you add --iplist-sources and/or
--iplist-destinations. Each IP is matched to the smallest existing IP list that contains it.
"""
import argparse, csv, difflib, ipaddress, os, re, shlex, subprocess, sys
from collections import defaultdict
from datetime import datetime, timedelta, timezone

LIMIT = 200000  # most flow records the PCE returns for one query
BROAD = {4: 2 ** 25, 6: 2 ** 96}  # warn about IP lists with more IPv4 or IPv6 addresses than this

p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
p.add_argument("--app", required=True, help="destination app label")
p.add_argument("--env", required=True, help="destination env label")
p.add_argument("--days", type=int, default=88, help="days of history to use (default 88)")
p.add_argument("--min-flows", type=int, default=10, help="skip services seen fewer times than this (default 10)")
p.add_argument("--include-blocked", action="store_true", help="also use blocked flows (default: potentially blocked only)")
p.add_argument("--cross-app-only", action="store_true", help="skip traffic inside the app itself")
p.add_argument("--iplist-sources", action="store_true", help="also create rules from IP lists to the app")
p.add_argument("--iplist-destinations", action="store_true", help="also create rules from the app to IP lists")
p.add_argument("--workloader", default="workloader.exe" if os.name == "nt" else "workloader",
               help="path to workloader (default: the copy in this folder)")
a = p.parse_args()

tool = os.path.abspath(a.workloader)
if not os.path.isfile(tool):
    sys.exit(f"Can't find {tool}. Run this in the workloader folder, or use --workloader PATH.")
out = re.sub(r"[^\w.-]+", "_", f"{a.app}_{a.env}")
os.makedirs(out, exist_ok=True)

def path(name):
    return os.path.join(out, name)

def export(name, *args, required=True):
    """Run a workloader export and return its rows."""
    f = path(name)
    if os.path.exists(f):
        os.remove(f)
    r = subprocess.run([tool, *args, "--out", "csv", "--output-file", f], capture_output=True, text=True)
    if r.returncode or (required and not os.path.exists(f)):
        sys.exit(f"workloader {args[0]} failed:\n{(r.stdout + r.stderr).strip()[-1500:]}")
    if not os.path.exists(f):
        return []
    with open(f, newline="", encoding="utf-8-sig") as h:
        return list(csv.DictReader(h))

def write(name, header, rows):
    if os.path.exists(path(name)):
        os.remove(path(name))
    if rows:
        with open(path(name), "w", newline="", encoding="utf-8") as h:
            csv.writer(h).writerows([header, *rows])

# 1. Find the app and env labels
print("1/4 Getting labels...")
labels = export("labels.csv", "label-export")
def href(key, value):
    have = {r["value"]: r["href"] for r in labels if r["key"] == key}
    if value not in have:
        lower = {v.lower(): v for v in have}
        close = [lower[m] for m in difflib.get_close_matches(value.lower(), lower, 5, 0.5)]
        sys.exit(f"No {key} label called '{value}'. Close matches: {', '.join(close) or 'none'}")
    return have[value]
with open(path("dst.txt"), "w") as h:
    h.write(f"{href('app', a.app)};{href('env', a.env)}\n")

# 2. Get the flows to the app, halving the dates whenever a query hits the limit
statuses = ["potentially_blocked"] + (["blocked"] if a.include_blocked else [])
print(f"2/4 Getting {' and '.join(statuses).replace('_', ' ')} flows to the app (this can take a few minutes)...")
def flows(way, start, end):
    side = "dst" if way == "in" else "src"
    rows = export(f"flows_{way}_{start}_{end}.csv", "legacy-explorer", f"--incl-{side}-file", path("dst.txt"),
                  "--excl-allowed", "--excl-unknown", *([] if a.include_blocked else ["--excl-blocked"]), "--max-results", str(LIMIT),
                  "--start", str(start), "--end", str(end))
    print(f"    {start} to {end}: {len(rows)} records")
    if len(rows) < LIMIT:
        return rows
    if start == end:
        print(f"    warning: {start} alone hit the limit, so some of its flows are missing")
        return rows
    mid = start + (end - start) // 2
    os.remove(path(f"flows_{way}_{start}_{end}.csv"))
    print("    hit the limit, splitting the dates")
    return flows(way, start, mid) + flows(way, mid + timedelta(days=1), end)
for f in os.listdir(out):
    if re.fullmatch(r"flows_(in_|out_)?[\d-]+_[\d-]+\.csv", f):
        os.remove(path(f))
today = datetime.now(timezone.utc).date()
first = today - timedelta(days=a.days)
records = flows("in", first, today)
outbound = []
if a.iplist_destinations:
    print("    now flows from the app...")
    outbound = flows("out", first, today)

# 3. Find the app's ruleset: a scope of exactly this app and env
print("3/4 Getting rulesets...")
dst, scope = f"{a.app} | {a.env}", f"app:{a.app};env:{a.env}"
existing = export("rulesets.csv", "ruleset-export", required=False)
match = [r for r in existing if set(r["scope"].split(";")) == set(scope.split(";"))]
if match:
    ruleset, new = match[0]["ruleset_name"], []
    if match[0]["enabled"].lower() != "true":
        print(f"    note: ruleset '{ruleset}' is disabled")
else:
    ruleset = dst if dst not in {r["ruleset_name"] for r in existing} else f"{dst} (from flows)"
    new = [[ruleset, "true", "Created from observed flows", scope]]

# IP lists, held as sorted address ranges for IPv4 and IPv6
def ranges(text):
    """Turn '10.0.0.0/8#note;1.1.1.1-1.1.1.9' into {4: merged ranges, 6: merged ranges}."""
    found = {4: [], 6: []}
    for entry in text.split(";"):
        entry = entry.split("#")[0].strip()
        try:
            if "-" in entry:
                lo, hi = (ipaddress.ip_address(x.strip()) for x in entry.split("-"))
            else:
                net = ipaddress.ip_network(entry, strict=False)
                lo, hi = net[0], net[-1]
        except ValueError:
            continue  # empty, or part of a description
        found[lo.version].append((int(lo), int(hi)))
    for v in found:
        merged = []
        for lo, hi in sorted(found[v]):
            if merged and lo <= merged[-1][1] + 1:
                merged[-1][1] = max(merged[-1][1], hi)
            else:
                merged.append([lo, hi])
        found[v] = merged
    return found

def subtract(inc, exc):
    left = []
    for lo, hi in inc:
        for xlo, xhi in exc:
            if xhi < lo or xlo > hi:
                continue
            if xlo > lo:
                left.append([lo, xlo - 1])
            lo = xhi + 1
        if lo <= hi:
            left.append([lo, hi])
    return left

iplists = []  # (name, {4: ranges, 6: ranges}, {4: size, 6: size})
if a.iplist_sources or a.iplist_destinations:
    for r in export("iplists.csv", "ipl-export", required=False):
        inc, exc = ranges(r["include"]), ranges(r["exclude"])
        have = {v: subtract(inc[v], exc[v]) for v in (4, 6)}
        size = {v: sum(hi - lo + 1 for lo, hi in have[v]) for v in (4, 6)}
        # Leave out "Any" lists, and names that rule-import would split
        if size[4] < 2 ** 32 and size[6] < 2 ** 128 and ";" not in r["name"]:
            iplists.append((r["name"], have, size))

cache = {}
def strictest(ip):
    """Name of the IP list with the fewest addresses that contains this IP."""
    if ip not in cache:
        addr = ipaddress.ip_address(ip)
        v, n = addr.version, int(addr)
        hits = [(size[v], name) for name, have, size in iplists if any(lo <= n <= hi for lo, hi in have[v])]
        cache[ip] = min(hits) if hits else None
    return cache[ip]

# 4. One rule per source app or IP list, with its ports combined
print("4/4 Building rules...")
totals, broad = defaultdict(int), {}
def add(kind, name, r):
    totals[kind, name, f"{r['port']} {r['protocol']}"] += int(r["num_flows"] or 0)
def add_ip(kind, ip, wanted, r):
    best = strictest(ip) if wanted else None
    if best:
        if best[0] > BROAD[ipaddress.ip_address(ip).version]:
            broad[best[1]] = best[0]
        add(kind, best[1], r)
    else:
        add(kind + "-none", ip, r)
for r in records:
    if r["policy_status"] in statuses:
        if r["src_app_group"] == "NA":
            add_ip("ip-in", r["src_ip"], a.iplist_sources, r)
        else:
            add("app", r["src_app_group"], r)
for r in outbound:
    if r["policy_status"] in statuses and r["dst_app_group"] == "NA":
        add_ip("ip-out", r["dst_ip"], True, r)

groups, skipped = defaultdict(list), []
for (kind, name, svc), n in sorted(totals.items()):
    parts = name.split(" | ")
    if kind == "ip-in-none" and not a.iplist_sources:
        why = "source is an IP address (use --iplist-sources)"
    elif kind.endswith("-none"):
        why = "IP address is not in any IP list, or only in an Any list"
    elif kind == "app" and (len(parts) != 2 or not all(parts)):
        why = "source workload has no app and env label"
    elif kind == "app" and a.cross_app_only and name == dst:
        why = "traffic inside the app (--cross-app-only)"
    elif not re.fullmatch(r"[1-9]\d* (TCP|UDP)", svc):
        why = "not a TCP or UDP port"
    elif n < a.min_flows:
        why = f"fewer than {a.min_flows} flows"
    else:
        groups[kind, name].append((svc, n))
        continue
    skipped.append([*((dst, name) if kind.startswith("ip-out") else (name, dst)), svc, n, why])

batch, rules = datetime.now().strftime("%Y%m%d%H%M%S"), []
for i, ((kind, name), svcs) in enumerate(sorted(groups.items()), 1):
    svcs.sort(key=lambda s: -s[1])
    # unscoped, src_all, src_labels, src_iplists, dst_all, dst_labels, dst_iplists
    if kind == "ip-in":
        side = ["true", "false", "", name, "true", "", ""]
    elif kind == "ip-out":  # intra-scope, so the source is only this app's workloads
        side = ["false", "true", "", "", "false", "", name]
    elif name == dst:
        side = ["false", "true", "", "", "true", "", ""]
    else:
        app, env = name.split(" | ")
        side = ["true", "false", f"app:{app};env:{env}", "", "true", "", ""]
    text = f"{dst} to IP list {name}" if kind == "ip-out" else f"{'IP list ' if kind == 'ip-in' else ''}{name} to {dst}"
    rules.append([ruleset, "allow", f"Observed: {text} ({sum(n for _, n in svcs)} flows)", "false", *side,
                  ";".join(s for s, _ in svcs), "workloads", "workloads", "workloader-flows",
                  f"{batch}-{out}-{i:04}"])
write("new_rulesets.csv", ["name", "enabled", "description", "scope"], new if rules else [])
write("new_rules.csv", ["ruleset_name", "rule_type", "rule_description", "rule_enabled", "unscoped_consumers",
      "src_all_workloads", "src_labels", "src_iplists", "dst_all_workloads", "dst_labels", "dst_iplists", "services",
      "src_resolve_labels_as", "dst_resolve_labels_as", "external_data_set", "external_data_reference"], rules)
write("skipped.csv", ["source", "destination", "service", "flows", "reason"], skipped)

if not records and not outbound:
    print("\nNo matching flows. Try more --days, or --include-blocked if the app is already enforced.")
print(f"\n{len(rules)} rules for ruleset '{ruleset}', {len(skipped)} services skipped. Files are in {out}/")
for r in rules:
    print(f"  {r[2]}: {r[11]}")
for name, n in sorted(broad.items()):
    print(f"  warning: IP list '{name}' is very broad ({n:,} addresses). Check its rules before enabling them")
if rules:
    run = ".\\workloader.exe" if os.name == "nt" else "./workloader"
    if a.workloader != p.get_default("workloader"):
        run = shlex.quote(a.workloader)
    print(f"\nReview {path('new_rules.csv')}, then run:")
    if new:
        print(f"  {run} ruleset-import {path('new_rulesets.csv')} --update-pce    (once only)")
    print(f"  {run} rule-import {path('new_rules.csv')} --match-on-ext    (preview)")
    print(f"  {run} rule-import {path('new_rules.csv')} --match-on-ext --update-pce")
