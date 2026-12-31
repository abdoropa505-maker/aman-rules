#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""اختبارات سدّت ثقوب ظهرت بهجوم على المجموعة نفسها.

كل اختبار هنا اتولد من تغيير مقصود في measure.py عدّى على المجموعة القديمة وهي خضرا.
يعني كل واحد منهم بيحمي سلوك كان ممكن يتكسر من غير ما حد ياخد باله.
"""

import inspect
import json
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

import measure  # noqa: E402
from test_measure import FAKE_AWS_KEY, Fixture, git, write  # noqa: E402


def ledger_facts(root):
    """النسختين مختلفين في التوقيع: 1.2.0 بياخد المسار، و1.3.0 بياخد الحقائق."""
    first = list(inspect.signature(measure.collect_ledger_facts).parameters)
    if first and first[0] == "facts":
        return measure.collect_ledger_facts(measure.collect_facts(root))
    return measure.collect_ledger_facts(root)


def days_ago(n):
    return (datetime.now(timezone.utc) - timedelta(days=n)).isoformat()


class RestoreBoundary(unittest.TestCase):
    """القاعدة ١١: الحد ٩٠ يوم والاسترجاع لازم يكون من بره المستضيف."""

    def _facts(self, days, source="https://gitlab.com/other/mirror.git", result="pass"):
        fx = Fixture()
        self.addCleanup(fx.cleanup)
        fx.init_git()
        write(fx.root, "a.py", "print(1)\n")
        write(fx.root, "RESTORE.log",
              json.dumps({"ts": days_ago(days), "ref": "v1.0.0", "result": result,
                          "source": source}) + "\n")
        fx.commit()
        return measure.collect_facts(fx.root)

    def test_restore_older_than_the_limit_breaks_the_rule(self):
        r = measure.check_restore(self._facts(200))
        self.assertEqual(r["verdict"], measure.BROKEN, r["reason"])
        self.assertIn("200", r["reason"])

    def test_restore_just_past_the_limit_breaks_the_rule(self):
        r = measure.check_restore(self._facts(95))
        self.assertEqual(r["verdict"], measure.BROKEN, r["reason"])

    def test_restore_from_the_same_host_is_not_offsite(self):
        r = measure.check_restore(self._facts(3, source="https://github.com/other/repo.git"))
        self.assertEqual(r["verdict"], measure.BROKEN, r["reason"])
        self.assertIn("نفس المستضيف", r["reason"])


class AttributionAndPins(unittest.TestCase):
    """القاعدتين ٢ و٤: الكوميت المجهول، والـlockfile."""

    def test_unattributed_commit_breaks_attribution(self):
        f = {"is_git": True, "commits_total": 4, "commits_signed": 4,
             "authors": ["a@x"], "unattributed": 1}
        r = measure.check_attribution(f)
        self.assertEqual(r["verdict"], measure.BROKEN, r["reason"])

    def test_missing_lockfile_breaks_canonical(self):
        f = {"deps_total": 3, "deps_exact": 3, "lockfiles": [],
             "tags": ["v1.0.0"], "latest_tag": "v1.0.0"}
        r = measure.check_canonical(f)
        self.assertEqual(r["verdict"], measure.BROKEN, r["reason"])
        self.assertIn("lockfile", r["reason"])


class ScorecardThresholds(unittest.TestCase):
    """القاعدة ٨: الدرجة والفحصين اللي بيقروا من Scorecard."""

    def _facts(self):
        fx = Fixture()
        self.addCleanup(fx.cleanup)
        fx.init_git()
        write(fx.root, ".github/workflows/ci.yml",
              "jobs:\n  t:\n    steps:\n      - uses: actions/checkout@" + "a" * 40 + "\n")
        fx.commit()
        return measure.collect_facts(fx.root)

    def test_low_scorecard_score_breaks_the_rule(self):
        r = measure.check_supply_chain(self._facts(), scorecard={"score": 4})
        self.assertEqual(r["verdict"], measure.BROKEN, r["reason"])
        self.assertIn("4", r["reason"])

    def test_low_pinned_dependencies_score_breaks_the_rule(self):
        sc = {"score": 9, "checks": {"Pinned-Dependencies": 3, "Branch-Protection": 10}}
        r = measure.check_supply_chain(self._facts(), scorecard=sc)
        self.assertEqual(r["verdict"], measure.BROKEN, r["reason"])
        self.assertIn("Pinned-Dependencies", r["reason"])


class WorkflowPermissions(unittest.TestCase):
    """القاعدة ٩: write-all في أول الـworkflow مكسور، مش معلن صلاحية."""

    def test_write_all_permissions_break_the_rule(self):
        fx = Fixture()
        self.addCleanup(fx.cleanup)
        fx.init_git()
        write(fx.root, "app.py", "print('hello')\n")
        write(fx.root, ".github/workflows/ci.yml",
              "permissions: write-all\njobs:\n  t:\n    steps:\n      - run: echo hi\n")
        fx.commit()
        r = measure.check_asvs(measure.collect_facts(fx.root))
        self.assertEqual(r["verdict"], measure.BROKEN, r["reason"])
        self.assertIn("permissions", r["reason"])


class AgentPolicy(unittest.TestCase):
    """القاعدة ١٠: السجل مطلوب، والأمر عالي الأثر في الكود لازم يكون معلن."""

    def _repo(self, policy, files=None):
        fx = Fixture()
        self.addCleanup(fx.cleanup)
        fx.init_git()
        write(fx.root, "AGENT.md", policy)
        for rel, text in (files or {}).items():
            write(fx.root, rel, text)
        fx.commit()
        return measure.collect_facts(fx.root)

    def test_high_impact_action_without_a_log_breaks_the_rule(self):
        policy = ("| الفعل | أثر عالي | موافقة | سجل |\n|---|---|---|---|\n"
                  "| نشر الحزمة | نعم | مطلوبة دائمًا | - |\n")
        r = measure.check_agent(self._repo(policy))
        self.assertEqual(r["verdict"], measure.BROKEN, r["reason"])
        self.assertIn("بلا سجل", r["reason"])

    def test_high_impact_command_missing_from_the_policy_breaks_the_rule(self):
        policy = ("| الفعل | أثر عالي | موافقة | سجل |\n|---|---|---|---|\n"
                  "| نشر الحزمة | نعم | مطلوبة دائمًا | publish.log |\n")
        r = measure.check_agent(self._repo(policy, {"scripts/clean.sh": "rm -rf /tmp/x\n"}))
        self.assertEqual(r["verdict"], measure.BROKEN, r["reason"])
        self.assertIn("rm-rf", r["reason"])


class SecretsInTheWorkingTree(unittest.TestCase):
    """القاعدة ٧: الفحص بيغطي الشغل الحالي مش التاريخ بس."""

    def test_secret_that_was_never_committed_is_still_found(self):
        fx = Fixture()
        self.addCleanup(fx.cleanup)
        fx.init_git()
        write(fx.root, "a.py", "print(1)\n")
        fx.commit()
        # مش متكومت: تاريخ git مايشوفهوش، والشغل الحالي شايفه.
        write(fx.root, "conf.py", 'AWS_KEY = "' + FAKE_AWS_KEY + '"\n')
        facts = measure.collect_facts(fx.root)
        r = measure.check_no_secret_in_history(facts)
        self.assertEqual(r["verdict"], measure.BROKEN, r["reason"])
        metric = [m for m in r["metrics"] if m["name"] == "secrets_in_worktree"][0]
        self.assertEqual(metric["value"], 1)

    def test_history_allowlist_silences_the_named_rule_and_path(self):
        fx = Fixture()
        self.addCleanup(fx.cleanup)
        fx.init_git()
        write(fx.root, "a.py", "print(1)\n")
        write(fx.root, ".secrets-allow", "github-token: a.py\n")
        fx.commit()
        facts = measure.collect_facts(fx.root)
        facts["history"] = {"available": True, "commits": 2, "placeholders": 0,
                            "bytes": 10, "truncated": False,
                            "secrets": [{"rule": "github-token", "file": "a.py", "line": 3,
                                         "commit": "abc123", "sample": "ghp_ab…mnop"}]}
        r = measure.check_no_secret_in_history(facts)
        self.assertEqual(r["verdict"], measure.VERIFIED, r["reason"])

    def test_allowlist_excuses_only_what_it_names(self):
        hits = [{"pattern": "github-token", "where": "a.py:1"},
                {"pattern": "aws-access-key-id", "where": "b.py:2"}]
        standing, excused = measure.excuse(hits, [("github-token", "a.py")])
        self.assertEqual(excused, 1)
        self.assertEqual([h["pattern"] for h in standing], ["aws-access-key-id"])


class Placeholders(unittest.TestCase):
    def test_a_value_with_three_distinct_characters_is_a_placeholder(self):
        self.assertTrue(measure.is_placeholder("aaabbbccc"))


class HistoryScanLimits(unittest.TestCase):
    def test_a_line_over_the_length_cap_is_skipped(self):
        patch = "@@@abc\n+++ b/x.py\n@@ -0,0 +1,1 @@\n+" + "x" * 5000 + " " + FAKE_AWS_KEY + "\n"
        h = measure.scan_history(measure.FakeGit({"log": patch}))
        self.assertEqual(h["secrets"], [])


class Incidents(unittest.TestCase):
    def test_incident_that_says_not_revoked_is_not_revoked(self):
        fx = Fixture()
        self.addCleanup(fx.cleanup)
        write(fx.root, "SECURITY-INCIDENTS.md",
              "# سجل الحوادث\n\n## 2026-12-20 — توكن\n"
              "- أُلغي من الخدمة: لا\n- اتشال من التاريخ: 2026-12-20\n")
        inc = measure.read_incidents(fx.root)
        self.assertEqual(len(inc), 1)
        self.assertFalse(inc[0]["revoked"])


if __name__ == "__main__":
    unittest.main()


class RoundTwo(unittest.TestCase):
    """الدور التاني من الهجوم: قواعد ومناطق ما اتلمستش في الدور الأول."""

    def test_a_short_secret_is_masked_to_three_characters(self):
        self.assertEqual(measure.mask_secret("abcdefghij"), "abc…")

    def test_dependencies_without_a_tag_break_the_rule(self):
        f = {"deps_total": 2, "deps_exact": 2, "lockfiles": ["requirements.txt"],
             "tags": [], "latest_tag": ""}
        r = measure.check_canonical(f)
        self.assertEqual(r["verdict"], measure.BROKEN, r["reason"])
        self.assertIn("وسم", r["reason"])

    def test_no_codeowners_breaks_authorization(self):
        f = {"codeowners": False, "signed_tags": 1, "tags": ["v1.0.0"], "release_workflow": True}
        r = measure.check_authorization(f, protection=True)
        self.assertEqual(r["verdict"], measure.BROKEN, r["reason"])
        self.assertIn("CODEOWNERS", r["reason"])

    def test_unhashed_binary_breaks_the_original_rule(self):
        f = {"binaries": ["assets/logo.png"], "binaries_unhashed": ["assets/logo.png"],
             "checksum_files": []}
        r = measure.check_original(f)
        self.assertEqual(r["verdict"], measure.BROKEN, r["reason"])

    def test_tests_that_no_ci_runs_break_the_execution_rule(self):
        fx = Fixture()
        self.addCleanup(fx.cleanup)
        fx.init_git()
        write(fx.root, "app/__init__.py", "")
        write(fx.root, "app/core.py", "def add(a, b):\n    return a + b\n")
        write(fx.root, "tests/test_core.py",
              "from app.core import add\n\ndef test_add():\n    assert add(1, 2) == 3\n")
        fx.commit()
        r = measure.check_execution(measure.collect_facts(fx.root))
        self.assertEqual(r["verdict"], measure.BROKEN, r["reason"])
        self.assertIn("أتمتة", r["reason"])

    def test_uncommitted_changes_break_the_ledger_record(self):
        f = {"commits_total": 3, "subjects": ["add the parser and its tests"] * 3,
             "is_git": True, "shallow": False, "roots": 1, "unrecorded": 2,
             "registers": [], "register_listed": 0, "register_total": 0}
        verdict, reason, _ = measure.check_ledger_record(f)
        self.assertEqual(verdict, measure.BROKEN, reason)
        self.assertIn("مش مكتوب", reason)

    def test_checksums_that_nobody_verifies_break_the_guarantee(self):
        f = {"binaries": ["assets/logo.png"], "binaries_unhashed": [],
             "checksum_files": ["SHA256SUMS"], "checksums_mismatched": [],
             "checksums_missing": [], "ci_checks_hashes": False, "verifier_text": "",
             "checksum_entries": 1}
        verdict, reason, _ = measure.check_ledger_guarantee(f)
        self.assertEqual(verdict, measure.BROKEN, reason)
        self.assertIn("محدش بيشيكها", reason)

    def test_a_broken_part_decides_the_ledger_verdict(self):
        parts = [(measure.BROKEN, "سجل مكسور", []),
                 (None, "شاهد", []),
                 (measure.VERIFIED, "ضمان", [])]
        self.assertEqual(measure.combine_ledger(parts)["verdict"], measure.BROKEN)

    def test_a_placeholder_in_the_working_tree_is_not_a_secret(self):
        fx = Fixture()
        self.addCleanup(fx.cleanup)
        fx.init_git()
        write(fx.root, "a.py", "print(1)\n")
        fx.commit()
        write(fx.root, "conf.py", 'API_KEY = "your_api_key_here"\n')
        facts = measure.collect_facts(fx.root)
        r = measure.check_no_secret_in_history(facts)
        self.assertEqual(r["verdict"], measure.VERIFIED, r["reason"])
        metric = [m for m in r["metrics"] if m["name"] == "worktree_placeholders_ignored"][0]
        self.assertEqual(metric["value"], 1)

    def test_a_secret_printed_to_a_log_breaks_the_rule(self):
        fx = Fixture()
        self.addCleanup(fx.cleanup)
        fx.init_git()
        write(fx.root, "app.py", 'def go(token):\n    print("token is", token)\n')
        fx.commit()
        r = measure.check_asvs(measure.collect_facts(fx.root))
        self.assertEqual(r["verdict"], measure.BROKEN, r["reason"])
        self.assertIn("لوج", r["reason"])


class FactCollector(unittest.TestCase):
    """الدور التالت: الحقائق نفسها. لو حقيقة اتقرات غلط، كل قاعدة بتقراها بتحكم غلط."""

    def _fx(self, files):
        fx = Fixture()
        self.addCleanup(fx.cleanup)
        fx.init_git()
        for rel, text in files.items():
            write(fx.root, rel, text)
        fx.commit()
        return fx

    def test_lockfile_is_detected(self):
        fx = self._fx({"app/__init__.py": "", "package-lock.json": "{}\n"})
        self.assertEqual(measure.collect_facts(fx.root)["lockfiles"], ["package-lock.json"])

    def test_a_test_file_under_tests_is_a_test_file(self):
        fx = self._fx({"app/__init__.py": "", "app/core.py": "def add(a, b):\n    return a + b\n",
                       "tests/helpers.py": "def helper():\n    return 1\n"})
        self.assertIn("tests/helpers.py", measure.collect_facts(fx.root)["test_files"])

    def test_a_release_workflow_is_detected(self):
        fx = self._fx({"a.py": "print(1)\n",
                       ".github/workflows/release.yml":
                       "on:\n  push:\n    tags: ['v*']\njobs:\n  p:\n    steps:\n      - run: echo hi\n"})
        self.assertTrue(measure.collect_facts(fx.root)["release_workflow"])

    def _fake(self, table):
        fx = Fixture()
        self.addCleanup(fx.cleanup)
        write(fx.root, "a.py", "print(1)\n")
        base = {"rev-parse --is-inside-work-tree": "true\n", "remote -v": "",
                "tag --list": "", "ls-files": "", "status --porcelain": ""}
        base.update(table)
        return measure.collect_facts(fx.root, git=measure.FakeGit(base))

    def test_signed_commits_are_counted_as_signed(self):
        facts = self._fake({"log --format=%G?": "G\nG\nU\n", "log --format=%ae": "a@x\nb@x\nc@x\n"})
        self.assertEqual(facts["commits_signed"], 3)

    def test_commits_with_no_author_are_counted_as_unattributed(self):
        facts = self._fake({"log --format=%G?": "G\nG\n",
                            "log --format=%ae": "a@x\nunknown@localhost\n"})
        self.assertEqual(facts["unattributed"], 1)

    def test_a_signed_tag_is_counted_as_signed(self):
        facts = self._fake({"tag --list": "v1\n",
                            "cat-file -p v1": "object abc\ntagger dev\n\nBEGIN PGP SIGNATURE\nxx\n"})
        self.assertEqual(facts["signed_tags"], 1)

    def test_uncommitted_changes_reach_the_ledger(self):
        fx = self._fx({"a.py": "print(1)\n"})
        write(fx.root, "b.py", "print(2)\n")  # مش متكومت
        verdict, reason, _ = measure.check_ledger_record(ledger_facts(fx.root))
        self.assertEqual(verdict, measure.BROKEN, reason)
        self.assertIn("مش مكتوب", reason)


class CommandLineAndReport(unittest.TestCase):
    """الدور الرابع: الـCLI والتقرير النصي ومسار --online وallowlist الـASVS."""

    def _repo(self, files=None):
        fx = Fixture()
        self.addCleanup(fx.cleanup)
        fx.init_git()
        base = {"app/__init__.py": "", "app/core.py": "def add(a, b):\n    return a + b\n",
                "tests/test_core.py": "from app.core import add\n\ndef test_add():\n    assert add(1, 2) == 3\n",
                ".github/workflows/ci.yml":
                    "permissions:\n  contents: read\njobs:\n  t:\n    steps:\n"
                    "      - run: python3 -m unittest discover -s tests\n",
                ".github/CODEOWNERS": "* @owner\n",
                "requirements.txt": "requests==2.31.0\n"}
        base.update(files or {})
        for rel, text in base.items():
            write(fx.root, rel, text)
        fx.commit()
        return fx.root

    def test_only_keeps_the_rule_that_was_asked_for(self):
        report = measure.measure(self._repo(), only=["supply_chain"])
        keys = [r["key"] for fam in report["families"] for r in fam["rules"]]
        self.assertEqual(keys, ["supply_chain"])

    def test_the_text_report_keeps_the_reason_and_the_fix(self):
        report = measure.measure(self._repo())
        text = measure.render_text(report)
        for fam in report["families"]:
            for r in fam["rules"]:
                self.assertIn(r["reason"], text, r["title"])
                for m in r["metrics"]:
                    self.assertIn(m["fix"], text, f"{r['title']} / {m['name']}")

    def test_online_branch_protection_reaches_the_authorization_rule(self):
        root = self._repo()
        without = [r for r in measure.measure(root)["rules"] if r["id"] == 6][0]
        self.assertEqual(without["verdict"], measure.UNKNOWN, without["reason"])
        with_online = [r for r in measure.measure(root, online={"branch_protection": True})["rules"]
                       if r["id"] == 6][0]
        self.assertEqual(with_online["verdict"], measure.VERIFIED, with_online["reason"])

    def test_the_asvs_allowlist_excuses_the_named_sink(self):
        root = self._repo({"app/run.py": "import os\nos.system('ls')\n",
                           ".cwe-allow": "CWE-78 os.system: app/run.py\n"})
        r = measure.check_asvs(measure.collect_facts(root))
        self.assertEqual(r["verdict"], measure.VERIFIED, r["reason"])
