# -*- coding: utf-8 -*-
"""اختبارات أداة القياس. كل عينة بتتبني على الطاير في مجلد مؤقت، مفيش شبكة."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import measure as M  # noqa: E402


def git_table(commits=3, subjects=None, status="", roots=1, shallow=False):
    """خريطة مخرجات git مزيفة: كوميتات بسلسلة واحدة."""
    subjects = subjects or ["إضافة أداة القياس والاختبارات"] * commits
    parents = []
    for i in range(commits):
        if i == 0:
            parents.append("c%d" % i if roots <= 1 else "c%d c-1" % i)
        else:
            parents.append("c%d c%d" % (i, i - 1))
    return {
        "rev-parse --is-inside-work-tree": "true\n",
        "rev-parse --is-shallow-repository": ("true\n" if shallow else "false\n"),
        "rev-list --parents HEAD": "\n".join(parents) + "\n",
        "log --format=%s": "\n".join(subjects) + "\n",
        "status --porcelain": status,
    }


class TempDirCase(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="lab-")

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def write(self, rel, text=""):
        path = os.path.join(self.dir, rel)
        os.makedirs(os.path.dirname(path) or self.dir, exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        return path

    def facts(self, **kw):
        return M.collect_facts(self.dir, git=M.FakeGit(git_table(**kw)))


class TestLedger(TempDirCase):
    def test_clean_chain_with_clear_messages_verifies(self):
        self.write("a.py", "x = 1\n")
        r = M.check_ledger(self.facts(commits=4))
        self.assertEqual(r["verdict"], M.VERIFIED)
        names = [m["name"] for m in r["metrics"]]
        self.assertIn("unrecorded_changes", names)
        self.assertIn("chain_append_only", names)

    def test_unrecorded_work_breaks_it(self):
        self.write("a.py", "x = 1\n")
        r = M.check_ledger(self.facts(status=" M a.py\n?? b.py\n"))
        self.assertEqual(r["verdict"], M.BROKEN)
        self.assertIn("2 تغيير", r["reason"])

    def test_vague_messages_break_it(self):
        self.write("a.py", "x = 1\n")
        r = M.check_ledger(self.facts(commits=4, subjects=["update"] * 4))
        self.assertEqual(r["verdict"], M.BROKEN)
        self.assertIn("رسالته متقولش", r["reason"])

    def test_two_roots_break_the_append_only_chain(self):
        self.write("a.py", "x = 1\n")
        r = M.check_ledger(self.facts(commits=3, roots=2))
        self.assertEqual(r["verdict"], M.BROKEN)
        self.assertIn("جذور", r["reason"])

    def test_shallow_clone_is_not_judged_on_chain(self):
        self.write("a.py", "x = 1\n")
        r = M.check_ledger(self.facts(commits=2, shallow=True))
        chain = [m for m in r["metrics"] if m["name"] == "chain_append_only"][0]
        self.assertEqual(chain["value"], 0)
        self.assertIn("سطحي", chain["note"])
        self.assertNotIn("جذور", r["reason"])

    def test_documents_folder_with_full_register_verifies(self):
        self.write("عقد-١.pdf", "x")
        self.write("عقد-٢.pdf", "x")
        self.write("INDEX.md", "عقد-١.pdf 2026-01-02\nعقد-٢.pdf 2026-01-03\n")
        f = M.collect_facts(self.dir, git=M.FakeGit({}))
        r = M.check_ledger(f)
        self.assertEqual(r["verdict"], M.VERIFIED)
        self.assertIn("100.0", r["reason"])

    def test_documents_folder_with_missing_register_is_unknown(self):
        self.write("عقد.pdf", "x")
        f = M.collect_facts(self.dir, git=M.FakeGit({}))
        r = M.check_ledger(f)
        self.assertEqual(r["verdict"], M.UNKNOWN)

    def test_partial_register_breaks_it(self):
        self.write("عقد-١.pdf", "x")
        self.write("عقد-٢.pdf", "x")
        self.write("عقد-٣.pdf", "x")
        self.write("INDEX.md", "عقد-١.pdf\n")
        f = M.collect_facts(self.dir, git=M.FakeGit({}))
        r = M.check_ledger(f)
        self.assertEqual(r["verdict"], M.BROKEN)
        self.assertIn("بيغطي", r["reason"])


class TestWitness(TempDirCase):
    def good(self):
        self.write("verify.sh", "#!/bin/sh\npython3 -m unittest discover -s tests\n")
        self.write(".github/workflows/ci.yml", "on:\n  push:\n    branches: [main]\n")
        self.write("REVIEW.md", "مراجعة مستقلة — 2026-12-19 — أحمد\n")

    def test_ci_verifier_and_dated_review_verify(self):
        self.good()
        r = M.check_witness(M.collect_facts(self.dir, git=M.FakeGit({})))
        self.assertEqual(r["verdict"], M.VERIFIED)

    def test_ci_that_never_runs_on_changes_breaks_it(self):
        self.write("verify.sh", "#!/bin/sh\npython3 -m unittest discover -s tests\n")
        self.write(".github/workflows/ci.yml", "on:\n  workflow_dispatch:\n")
        self.write("REVIEW.md", "مراجعة 2026-12-19\n")
        r = M.check_witness(M.collect_facts(self.dir, git=M.FakeGit({})))
        self.assertEqual(r["verdict"], M.BROKEN)
        self.assertIn("مش بيشتغل على التغييرات", r["reason"])

    def test_review_without_date_leaves_the_human_witness_unmeasured(self):
        self.good()
        self.write("REVIEW.md", "مراجعة مستقلة، تمام.\n")
        r = M.check_witness(M.collect_facts(self.dir, git=M.FakeGit({})))
        self.assertEqual(r["verdict"], M.UNKNOWN)
        self.assertIn("المستضيف", r["reason"])

    def test_no_ci_at_all_is_broken_not_unknown(self):
        self.write("a.py", "x = 1\n")
        r = M.check_witness(M.collect_facts(self.dir, git=M.FakeGit({})))
        self.assertEqual(r["verdict"], M.BROKEN)
        self.assertIn("مفيش CI", r["reason"])

    def test_empty_folder_is_unknown(self):
        r = M.check_witness(M.collect_facts(self.dir, git=M.FakeGit({})))
        self.assertEqual(r["verdict"], M.UNKNOWN)


class TestGuarantee(TempDirCase):
    def test_matching_checksums_enforced_in_ci_verify(self):
        self.write("logo.png", "bytes")
        digest = M.hash_file(os.path.join(self.dir, "logo.png"), "sha256")
        self.write("SHA256SUMS", "%s  logo.png\n" % digest)
        self.write(".github/workflows/ci.yml", "on:\n  push:\nrun: sha256sum -c SHA256SUMS\n")
        r = M.check_guarantee(M.collect_facts(self.dir, git=M.FakeGit({})))
        self.assertEqual(r["verdict"], M.VERIFIED)

    def test_tampered_asset_breaks_it(self):
        self.write("logo.png", "bytes")
        self.write("SHA256SUMS", "%s  logo.png\n" % ("0" * 64))
        r = M.check_guarantee(M.collect_facts(self.dir, git=M.FakeGit({})))
        self.assertEqual(r["verdict"], M.BROKEN)
        self.assertIn("مش مطابقة", r["reason"])

    def test_binary_without_checksums_breaks_it(self):
        self.write("logo.png", "bytes")
        r = M.check_guarantee(M.collect_facts(self.dir, git=M.FakeGit({})))
        self.assertEqual(r["verdict"], M.BROKEN)
        self.assertIn("من غير بصمة", r["reason"])

    def test_checksums_nobody_runs_break_it(self):
        self.write("logo.png", "bytes")
        digest = M.hash_file(os.path.join(self.dir, "logo.png"), "sha256")
        self.write("SHA256SUMS", "%s  logo.png\n" % digest)
        r = M.check_guarantee(M.collect_facts(self.dir, git=M.FakeGit({})))
        self.assertEqual(r["verdict"], M.BROKEN)
        self.assertIn("محدش بيشيكها", r["reason"])

    def test_no_binaries_is_a_vacuous_pass(self):
        self.write("a.py", "x = 1\n")
        r = M.check_guarantee(M.collect_facts(self.dir, git=M.FakeGit({})))
        self.assertEqual(r["verdict"], M.VERIFIED)


class TestCombine(unittest.TestCase):
    def part(self, verdict):
        return M.result(verdict, "سبب", [M.metric("m", 1, "عدد", "أمر")])

    def test_worst_wins(self):
        rule = M.combine([self.part(M.VERIFIED), self.part(M.BROKEN), self.part(M.UNKNOWN)])
        self.assertEqual(rule["verdict"], M.BROKEN)
        self.assertEqual(len(rule["metrics"]), 3)

    def test_unknown_when_nothing_broken(self):
        rule = M.combine([self.part(M.VERIFIED), self.part(M.UNKNOWN), self.part(M.VERIFIED)])
        self.assertEqual(rule["verdict"], M.UNKNOWN)

    def test_reason_names_each_part(self):
        rule = M.combine([self.part(M.VERIFIED), self.part(M.BROKEN), self.part(M.VERIFIED)])
        for label in ("السجل", "الشاهد", "الرهن"):
            self.assertIn(label, rule["reason"])


class TestContract(TempDirCase):
    def test_json_keys_match_the_aman_rules_contract(self):
        self.write("a.py", "x = 1\n")
        report = M.measure(self.dir, git=M.FakeGit(git_table()))
        self.assertEqual(set(report), {"tool", "version", "target", "rules", "summary"})
        self.assertEqual(set(report["summary"]), {"verified", "broken", "unknown"})
        self.assertEqual(set(report["rules"][0]),
                         {"id", "key", "title", "verdict", "reason", "metrics"})
        self.assertEqual(set(report["rules"][0]["metrics"][0]),
                         {"name", "value", "unit", "fix"})
        self.assertIn(report["rules"][0]["verdict"], M.VERDICT_AR)

    def test_rule_id_is_seven_so_merging_keeps_the_number(self):
        self.write("a.py", "x = 1\n")
        report = M.measure(self.dir, git=M.FakeGit(git_table()))
        self.assertEqual(report["rules"][0]["id"], 7)
        self.assertEqual(report["rules"][0]["key"], "ledger")

    def test_label_replaces_the_absolute_path(self):
        self.write("a.py", "x = 1\n")
        report = M.measure(self.dir, git=M.FakeGit(git_table()), label="owner/repo@abc1234")
        self.assertEqual(report["target"], "owner/repo@abc1234")

    def test_text_render_carries_the_verdict_words(self):
        self.write("a.py", "x = 1\n")
        report = M.measure(self.dir, git=M.FakeGit(git_table()))
        text = M.render_text(report)
        self.assertIn(M.VERDICT_AR[report["rules"][0]["verdict"]], text)
        self.assertIn("الإجمالي", text)

    def test_missing_path_exits_two(self):
        self.assertEqual(M.main([os.path.join(self.dir, "nope")]), 2)


@unittest.skipUnless(shutil.which("git"), "git مش متاح")
class TestRealRepo(TempDirCase):
    """قياس مستودع git حقيقي: من غير حقن أي مخرجات مزيفة."""

    def git(self, *args):
        subprocess.run(["git", "-C", self.dir] + list(args), check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def setUp(self):
        super().setUp()
        self.git("init", "-q")
        self.git("config", "user.email", "t@example.com")
        self.git("config", "user.name", "tester")

    def commit(self, msg, rel="a.py", body="x = 1\n"):
        self.write(rel, body)
        self.git("add", "-A")
        self.git("commit", "-q", "-m", msg)

    def test_real_history_is_recorded_and_clean(self):
        self.commit("إضافة أول ملف للأداة")
        report = M.measure(self.dir)
        ledger = [r for r in report["rules"]][0]
        self.assertIn("1 عملية مكتوبة", ledger["reason"])

    def test_real_dirty_tree_is_caught(self):
        self.commit("إضافة أول ملف للأداة")
        self.write("b.py", "y = 2\n")
        report = M.measure(self.dir)
        self.assertIn("1 تغيير في الشجرة مش مكتوب", report["rules"][0]["reason"])


if __name__ == "__main__":
    unittest.main()
