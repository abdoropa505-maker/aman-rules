#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""بيتأكد إن التقرير اللي الأداة بتطلعه كامل: كل قاعدة ليها حكم، والمجموع بيطابق.

الخطوة القديمة كانت `measure.py . > /dev/null`: بتثبت إن الأداة ماوقعتش وبس.
تقرير فيه كل قاعدة «مش قابلة للقياس» كان بيعدي زي التقرير السليم.
"""

import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import measure  # noqa: E402

ALLOWED = (measure.VERIFIED, measure.BROKEN, measure.UNKNOWN)


def main():
    out = subprocess.run([sys.executable, "measure.py", ".", "--json"],
                         capture_output=True, text=True)
    if out.returncode != 0:
        print("::error::measure.py exited non-zero")
        print(out.stderr[-2000:])
        return 1
    report = json.loads(out.stdout)
    rules = [r for fam in report["families"] for r in fam["rules"]]
    if not rules:
        print("::error::the report has no rules")
        return 1
    bad = [r["title"] for r in rules if r["verdict"] not in ALLOWED]
    if bad:
        print(f"::error::rules with no verdict: {'، '.join(bad)}")
        return 1
    counted = sum(report["summary_all"].values())
    if counted != len(rules):
        print(f"::error::summary counts {counted} rules, the report carries {len(rules)}")
        return 1
    for r in rules:
        if not r.get("metrics"):
            print(f"::error::rule without metrics: {r['title']}")
            return 1
        for m in r["metrics"]:
            if not str(m.get("fix", "")).strip():
                print(f"::error::metric without a fix: {r['title']} / {m['name']}")
                return 1
    print(f"report ok: {len(rules)} rules judged, {counted} counted")
    return 0


if __name__ == "__main__":
    sys.exit(main())
