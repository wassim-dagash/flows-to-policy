#!/usr/bin/env python3
"""Build inbound Illumio allow rules for ONE app from its potentially blocked traffic.

  python3 app_flows_to_rules.py --app yelb --env Production

Run it in the folder that holds workloader and pce.yaml. It only runs workloader exports, so it
never changes the PCE. Files go in a folder named after the app. Rules are created disabled.
"""
import argparse, csv, difflib, os, re, shlex, subprocess, sys
from collections import defaultdict
from datetime import datetime, timedelta, timezone

LIMIT = 200000  # most flow records the PCE returns for one query

p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
p.add_argument("--app", required=True, help="destination app label")
p.add_argument("--env", required=True, help="destination env label")
p.add_argument("--days", type=int, default=88, help="days of history to use (default 88)")
p.add_argument("--min-flows", type=int, default=10, help="skip services seen fewer times than this (default 10)")
p.add_argument("--include-blocked", action="store_true", help="also use blocked flows (default: potentially blocked only)")
p.add_argument("--cross-app-only", action="store_true", help="skip traffic inside the app itself")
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
def flows(start, end):
    rows = export(f"flows_{start}_{end}.csv", "legacy-explorer", "--incl-dst-file", path("dst.txt"),
                  "--excl-allowed", "--excl-unknown", *([] if a.include_blocked else ["--excl-blocked"]), "--max-results", str(LIMIT),
                  "--start", str(start), "--end", str(end))
    print(f"    {start} to {end}: {len(rows)} records")
    if len(rows) < LIMIT:
        return rows
    if start == end:
        print(f"    warning: {start} alone hit the limit, so some of its flows are missing")
        return rows
    mid = start + (end - start) // 2
    os.remove(path(f"flows_{start}_{end}.csv"))
    print("    hit the limit, splitting the dates")
    return flows(start, mid) + flows(mid + timedelta(days=1), end)
for f in os.listdir(out):
    if re.fullmatch(r"flows_[\d-]+_[\d-]+\.csv", f):
        os.remove(path(f))
today = datetime.now(timezone.utc).date()
records = flows(today - timedelta(days=a.days), today)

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

# 4. One inbound rule per source app, with its ports combined
print("4/4 Building rules...")
totals = defaultdict(int)
for r in records:
    if r["policy_status"] in statuses:
        totals[r["src_app_group"], f"{r['port']} {r['protocol']}"] += int(r["num_flows"] or 0)
sources, skipped = defaultdict(list), []
for (src, svc), n in sorted(totals.items()):
    parts = src.split(" | ")
    if src == "NA":
        why = "source is an IP address, not a workload: needs an IP list rule"
    elif len(parts) != 2 or not all(parts):
        why = "source workload has no app and env label"
    elif a.cross_app_only and src == dst:
        why = "traffic inside the app (--cross-app-only)"
    elif not re.fullmatch(r"[1-9]\d* (TCP|UDP)", svc):
        why = "not a TCP or UDP port"
    elif n < a.min_flows:
        why = f"fewer than {a.min_flows} flows"
    else:
        sources[src].append((svc, n))
        continue
    skipped.append([src, dst, svc, n, why])

batch, rules = datetime.now().strftime("%Y%m%d%H%M%S"), []
for i, (src, svcs) in enumerate(sorted(sources.items()), 1):
    svcs.sort(key=lambda s: -s[1])
    same = src == dst
    app, env = src.split(" | ")
    rules.append([ruleset, "allow", f"Observed: {src} to {dst} ({sum(n for _, n in svcs)} flows)", "false",
                  str(not same).lower(), str(same).lower(), "" if same else f"app:{app};env:{env}", "true", "",
                  ";".join(s for s, _ in svcs), "workloads", "workloads", "workloader-flows",
                  f"{batch}-{out}-{i:04}"])
write("new_rulesets.csv", ["name", "enabled", "description", "scope"], new if rules else [])
write("new_rules.csv", ["ruleset_name", "rule_type", "rule_description", "rule_enabled", "unscoped_consumers",
      "src_all_workloads", "src_labels", "dst_all_workloads", "dst_labels", "services", "src_resolve_labels_as",
      "dst_resolve_labels_as", "external_data_set", "external_data_reference"], rules)
write("skipped.csv", ["src_app_group", "dst_app_group", "service", "flows", "reason"], skipped)

if not records:
    print("\nNo matching flows. Try more --days, or --include-blocked if the app is already enforced.")
print(f"\n{len(rules)} rules for ruleset '{ruleset}', {len(skipped)} services skipped. Files are in {out}/")
for r in rules:
    print(f"  {r[2]}: {r[9]}")
if rules:
    run = ".\\workloader.exe" if os.name == "nt" else "./workloader"
    if a.workloader != p.get_default("workloader"):
        run = shlex.quote(a.workloader)
    print(f"\nReview {path('new_rules.csv')}, then run:")
    if new:
        print(f"  {run} ruleset-import {path('new_rulesets.csv')} --update-pce    (once only)")
    print(f"  {run} rule-import {path('new_rules.csv')} --match-on-ext    (preview)")
    print(f"  {run} rule-import {path('new_rules.csv')} --match-on-ext --update-pce")
