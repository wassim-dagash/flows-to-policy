#!/usr/bin/env python3
"""Convert a workloader appgroup-flow-summary export into import-ready CSVs.

  python3 flows_to_rules.py flows.csv --rulesets rulesets.csv --min-flows 10

Writes new_rulesets.csv (only app groups with no matching ruleset), new_rules.csv
and skipped.csv. It only reads and writes local files. Rules are disabled unless --enable is used.
"""
import argparse, csv, os, re, sys
from collections import defaultdict
from datetime import datetime

p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
p.add_argument("flows", help="CSV from: workloader appgroup-flow-summary (without --consolidate)")
p.add_argument("--rulesets", help="CSV from: workloader ruleset-export")
p.add_argument("--min-flows", type=int, default=1, help="skip services seen fewer times than this")
p.add_argument("--enable", action="store_true", help="create rules enabled (default: disabled)")
a = p.parse_args()

def read(path, needed):
    with open(path, newline="", encoding="utf-8-sig") as f:
        r = csv.DictReader(f)
        missing = set(needed) - set(r.fieldnames or [])
        if missing:
            sys.exit(f"{path}: missing columns {sorted(missing)}. Is this the right export?")
        return list(r)

def write(path, header, rows):
    if not rows:
        if os.path.exists(path):
            os.remove(path)  # don't leave a stale file from an earlier run
        return
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(header)
        w.writerows(rows)

def labels(group):
    parts = group.split(" | ")
    return f"app:{parts[0]};env:{parts[1]}" if len(parts) == 2 and all(parts) else None

# Existing rulesets, matched on a scope of exactly one app and one env label
by_scope, names = {}, set()
if a.rulesets:
    for r in read(a.rulesets, ["ruleset_name", "scope", "enabled"]):
        names.add(r["ruleset_name"])
        if "|" not in r["scope"]:
            by_scope.setdefault(frozenset(r["scope"].split(";")), r)

# Total the not-yet-allowed flows for each source, destination and service
totals = defaultdict(int)
for r in read(a.flows, ["src_app_group", "dst_app_group", "service", "potentially_blocked_flows", "blocked_flows"]):
    n = int(r["potentially_blocked_flows"] or 0) + int(r["blocked_flows"] or 0)
    if n:
        totals[r["src_app_group"], r["dst_app_group"], r["service"]] += n

pairs, skipped = defaultdict(list), []
for (src, dst, svc), n in sorted(totals.items()):
    if not labels(src) or not labels(dst):
        why = "source or destination has no app and env label"
    elif not re.fullmatch(r"[1-9]\d* (TCP|UDP)", svc):
        why = "not a TCP or UDP port"
    elif n < a.min_flows:
        why = f"fewer than {a.min_flows} flows"
    else:
        pairs[src, dst].append((svc, n))
        continue
    skipped.append([src, dst, svc, n, why])

batch = datetime.now().strftime("%Y%m%d%H%M%S")
rulesets, rules, target = [], [], {}
for i, ((src, dst), svcs) in enumerate(sorted(pairs.items(), key=lambda x: (x[0][1], x[0][0])), 1):
    if dst not in target:
        found = by_scope.get(frozenset(labels(dst).split(";")))
        if found:
            target[dst] = found["ruleset_name"]
            if found["enabled"].lower() != "true":
                print(f"note: existing ruleset '{found['ruleset_name']}' is disabled")
        else:
            name = dst if dst not in names else f"{dst} (from flows)"
            target[dst] = name
            rulesets.append([name, "true", "Created from observed flows", labels(dst)])
    svcs.sort(key=lambda s: -s[1])
    same = src == dst  # same app group: intra-scope rule
    rules.append([target[dst], "allow", f"Observed: {src} to {dst} ({sum(n for _, n in svcs)} flows)",
                  str(a.enable).lower(), str(not same).lower(), str(same).lower(), "" if same else labels(src),
                  "true", "", ";".join(s for s, _ in svcs), "workloads", "workloads",
                  "workloader-flows", f"{batch}-{i:04}"])

write("new_rulesets.csv", ["name", "enabled", "description", "scope"], rulesets)
write("new_rules.csv", ["ruleset_name", "rule_type", "rule_description", "rule_enabled", "unscoped_consumers",
      "src_all_workloads", "src_labels", "dst_all_workloads", "dst_labels", "services", "src_resolve_labels_as",
      "dst_resolve_labels_as", "external_data_set", "external_data_reference"], rules)
write("skipped.csv", ["src_app_group", "dst_app_group", "service", "flows", "reason"], skipped)
print(f"{len(rules)} rules, {len(rulesets)} new rulesets, {len(skipped)} services skipped")
