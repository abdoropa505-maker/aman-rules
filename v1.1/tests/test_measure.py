#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""اختبارات أداة القياس نفسها. تشغيل: python3 -m unittest discover -s tests -v"""

import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import measure  # noqa: E402

# قيم الاختبار دي متجمّعة من أجزاء عن قصد: الأداة بتفحص تاريخ المستودع اللي هي فيه،
# فلو القيم دي اتكتبت كاملة في الملف، كانت الأداة هتعدّها سر في تاريخ نفس المستودع.
FAKE_AWS_KEY = "AKIA" + "Z7QW4RTY6UIOP2AS"
FAKE_GH_TOKEN = "ghp_" + "aB3dE5gH7jK9mN1pQ3sT5vX7zA9cE1gI3kM5"
FAKE_PASSWORD = "hunter2" + "hunter2"
FAKE_PEM = "-----BEGIN " + "RSA PRIVATE KEY-----"


def git(root, *args):
    subprocess.run(
        ["git", "-C", root] + list(args),
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )


def write(root, rel, text, binary=False):
    full = os.path.join(root, rel)
    os.makedirs(os.path.dirname(full) or root, exist_ok=True)
    mode = "wb" if binary else "w"
    with open(full, mode) as fh:
        fh.write(text)


class Fixture:
    """مستودع صغير على القرص، بيتشال بعد كل اختبار."""

    def __init__(self):
        self.root = tempfile.mkdtemp(prefix="measure-fixture-")

    def init_git(self, remote="https://github.com/owner/repo.git"):
        git(self.root, "init", "-q", "-b", "main")
        git(self.root, "config", "user.email", "dev@example.com")
        git(self.root, "config", "user.name", "dev")
        git(self.root, "config", "commit.gpgsign", "false")
        if remote:
            git(self.root, "remote", "add", "origin", remote)

    def commit(self, msg="init"):
        git(self.root, "add", "-A")
        git(self.root, "commit", "-qm", msg)

    def tag(self, name):
        git(self.root, "tag", "-a", name, "-m", name)

    def cleanup(self):
        shutil.rmtree(self.root, ignore_errors=True)


class TestParsers(unittest.TestCase):
    def test_host_of(self):
        cases = {
            "https://github.com/a/b.git": "github.com",
            "git@github.com:a/b.git": "github.com",
            "ssh://git@gitlab.com:22/a/b.git": "gitlab.com",
            "https://user:pass@example.org/x/y": "example.org",
            "https://gitea.local/a/b": "gitea.local",
            "/local/path/repo": "",
            "": "",
        }
        for url, host in cases.items():
            self.assertEqual(measure.host_of(url), host, url)

    def test_requirements_exact_and_ranges(self):
        text = "\n".join([
            "# comment",
            "requests==2.31.0",
            "click>=8.1",
            "flask",
            "uvicorn[standard]==0.30.0  # pinned",
            "-r other.txt",
            "numpy==1.26.*",
        ])
        specs = {n: (e, s) for n, e, s in measure.specs_from_requirements(text)}
        self.assertTrue(specs["requests"][0])
        self.assertFalse(specs["click"][0])
        self.assertFalse(specs["flask"][0])
        self.assertTrue(specs["uvicorn"][0])
        self.assertTrue(specs["numpy"][0])
        self.assertNotIn("other", specs)

    def test_package_json(self):
        text = json.dumps({
            "dependencies": {"react": "^18.2.0", "left-pad": "1.3.0"},
            "devDependencies": {"jest": "~29.0.0"},
        })
        specs = {n: e for n, e, _ in measure.specs_from_package_json(text)}
        self.assertFalse(specs["react"])
        self.assertTrue(specs["left-pad"])
        self.assertFalse(specs["jest"])

    def test_pyproject(self):
        text = (
            "[project]\n"
            'name = "demo"\n'
            'dependencies = [\n  "requests==2.31.0",\n  "click>=8.1",\n]\n'
            "[tool.poetry.dependencies]\n"
            'python = "^3.10"\n'
            'httpx = "^0.27"\n'
        )
        specs = {n: e for n, e, _ in measure.specs_from_pyproject(text)}
        self.assertTrue(specs["requests"])
        self.assertFalse(specs["click"])
        self.assertFalse(specs["httpx"])
        self.assertNotIn("python", specs)

    def test_checksums(self):
        text = "a" * 64 + "  build/app.bin\n" + "b" * 40 + " *docs/x.pdf\n"
        names = measure.parse_checksums(text)
        self.assertEqual(names, {"build/app.bin", "docs/x.pdf"})


class TestFacts(unittest.TestCase):
    def setUp(self):
        self.fx = Fixture()

    def tearDown(self):
        self.fx.cleanup()

    def test_not_a_repo(self):
        write(self.fx.root, "a.py", "print(1)\n")
        facts = measure.collect_facts(self.fx.root)
        self.assertFalse(facts["is_git"])

    def test_remotes_and_hosts(self):
        self.fx.init_git()
        git(self.fx.root, "remote", "add", "mirror", "git@gitlab.com:owner/repo.git")
        write(self.fx.root, "a.py", "print(1)\n")
        self.fx.commit()
        facts = measure.collect_facts(self.fx.root)
        hosts = sorted({measure.host_of(u) for _, u in facts["remotes"]})
        self.assertEqual(hosts, ["github.com", "gitlab.com"])

    def test_tags_and_latest(self):
        self.fx.init_git()
        write(self.fx.root, "a.py", "print(1)\n")
        self.fx.commit()
        self.fx.tag("v0.1.0")
        self.fx.tag("v0.2.0")
        facts = measure.collect_facts(self.fx.root)
        self.assertEqual(len(facts["tags"]), 2)
        self.assertIn(facts["latest_tag"], ("v0.1.0", "v0.2.0"))

    def test_binary_without_hash_then_with_hash(self):
        self.fx.init_git()
        write(self.fx.root, "a.py", "print(1)\n")
        write(self.fx.root, "assets/logo.png", b"\x89PNG\r\n\x1a\n\x00\x00", binary=True)
        self.fx.commit()
        facts = measure.collect_facts(self.fx.root)
        self.assertEqual(facts["binaries"], ["assets/logo.png"])
        self.assertEqual(facts["binaries_unhashed"], ["assets/logo.png"])

        import hashlib
        digest = hashlib.sha256(open(os.path.join(self.fx.root, "assets/logo.png"), "rb").read()).hexdigest()
        write(self.fx.root, "SHA256SUMS", f"{digest}  assets/logo.png\n")
        facts = measure.collect_facts(self.fx.root)
        self.assertEqual(facts["binaries_unhashed"], [])

    def test_tests_and_ci_detected(self):
        self.fx.init_git()
        write(self.fx.root, "app/__init__.py", "")
        write(self.fx.root, "app/core.py", "def add(a, b):\n    return a + b\n")
        write(self.fx.root, "tests/test_core.py",
              "from app.core import add\n\ndef test_add():\n    assert add(1, 2) == 3\n")
        write(self.fx.root, ".github/workflows/ci.yml",
              "jobs:\n  test:\n    steps:\n      - run: python3 -m unittest discover -s tests\n")
        write(self.fx.root, ".github/CODEOWNERS", "* @owner\n")
        self.fx.commit()
        facts = measure.collect_facts(self.fx.root)
        self.assertEqual(facts["test_files"], ["tests/test_core.py"])
        self.assertTrue(facts["ci_runs_tests"])
        self.assertTrue(facts["codeowners"])
        self.assertTrue(measure.tests_call_real_code(facts))


class TestCiDetection(unittest.TestCase):
    def test_direct_runner(self):
        self.assertTrue(measure.ci_runs_tests("steps:\n  - run: pytest -q\n"))

    def test_make_hop(self):
        makefile = "test:\n\tpython3 -m pytest tests\n\nci: test\n"
        self.assertTrue(measure.ci_runs_tests("steps:\n  - run: make ci\n", makefile))

    def test_make_target_without_tests_is_not_a_run(self):
        makefile = "ci:\n\tdocker build .\n"
        self.assertFalse(measure.ci_runs_tests("steps:\n  - run: make ci\n", makefile))

    def test_no_ci(self):
        self.assertFalse(measure.ci_runs_tests(""))


class TestMultiplicityMirrors(unittest.TestCase):
    """القاعدة ١: المرآة إعداد بيتقرا وقت التشغيل، والأداة مش بتدّعي إن مفيش مرآة."""

    def _facts(self, **over):
        f = {"is_git": True, "remotes": [("origin", "https://github.com/owner/repo.git")],
             "mirrors": [], "mirrors_given": False}
        f.update(over)
        return f

    def test_one_host_without_mirrors_is_unknown_not_broken(self):
        r = measure.check_multiplicity(self._facts())
        self.assertEqual(r["verdict"], measure.UNKNOWN)
        self.assertIn("--mirrors", r["reason"])

    def test_declared_mirror_on_another_host_verifies(self):
        f = self._facts(mirrors=["https://gitlab.com/owner/repo.git"], mirrors_given=True)
        r = measure.check_multiplicity(f)
        self.assertEqual(r["verdict"], measure.VERIFIED)
        self.assertIn("gitlab.com", r["reason"])
        self.assertIn("github.com", r["reason"])

    def test_declared_mirror_on_the_same_host_breaks(self):
        f = self._facts(mirrors=["https://github.com/owner/repo-mirror.git"], mirrors_given=True)
        self.assertEqual(measure.check_multiplicity(f)["verdict"], measure.BROKEN)

    def test_cli_accepts_mirrors_and_reports_verified(self):
        fx = Fixture()
        try:
            fx.init_git()
            write(fx.root, "a.py", "print(1)\n")
            fx.commit()
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = measure.main([fx.root, "--json", "--mirrors=gitlab.com"])
            self.assertEqual(code, 0)
            report = json.loads(out.getvalue())
            rule = None
            for family in report["families"]:
                for r in family["rules"]:
                    if r["key"] == "multiplicity":
                        rule = r
            self.assertIsNotNone(rule)
            self.assertEqual(rule["verdict"], measure.VERIFIED)
            declared = [m for m in rule["metrics"] if m["name"] == "declared_mirrors"]
            self.assertEqual(declared[0]["value"], 1)
            self.assertIn("gitlab.com", declared[0]["note"])
        finally:
            fx.cleanup()

    def test_cli_without_mirrors_stays_unknown(self):
        fx = Fixture()
        try:
            fx.init_git()
            write(fx.root, "a.py", "print(1)\n")
            fx.commit()
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                measure.main([fx.root, "--json"])
            report = json.loads(out.getvalue())
            for family in report["families"]:
                for r in family["rules"]:
                    if r["key"] == "multiplicity":
                        self.assertEqual(r["verdict"], measure.UNKNOWN)
        finally:
            fx.cleanup()


class TestChecks(unittest.TestCase):
    def test_attribution_full_and_partial(self):
        f = {"is_git": True, "commits_total": 4, "commits_signed": 4,
             "authors": ["a@x", "b@x"], "unattributed": 0}
        self.assertEqual(measure.check_attribution(f)["verdict"], measure.VERIFIED)
        f["commits_signed"] = 2
        r = measure.check_attribution(f)
        self.assertEqual(r["verdict"], measure.BROKEN)
        self.assertIn("2 من 4", r["reason"])

    def test_attribution_unknown_without_git(self):
        f = {"is_git": False, "commits_total": 0, "commits_signed": 0, "authors": [], "unattributed": 0}
        self.assertEqual(measure.check_attribution(f)["verdict"], measure.UNKNOWN)

    def test_authorization_needs_online_fact(self):
        f = {"codeowners": True, "signed_tags": 1, "tags": ["v1.0.0"], "release_workflow": True}
        self.assertEqual(measure.check_authorization(f, protection=None)["verdict"], measure.UNKNOWN)
        self.assertEqual(measure.check_authorization(f, protection=False)["verdict"], measure.BROKEN)
        self.assertEqual(measure.check_authorization(f, protection=True)["verdict"], measure.VERIFIED)

    def test_authorization_unsigned_tags_break(self):
        f = {"codeowners": True, "signed_tags": 0, "tags": ["v1", "v2", "v3"], "release_workflow": False}
        r = measure.check_authorization(f, protection=True)
        self.assertEqual(r["verdict"], measure.BROKEN)
        self.assertIn("3", r["reason"])

    def test_canonical_verdicts(self):
        f = {"deps_total": 0, "deps_exact": 0, "lockfiles": [], "tags": [], "latest_tag": ""}
        self.assertEqual(measure.check_canonical(f)["verdict"], measure.UNKNOWN)
        f = {"deps_total": 2, "deps_exact": 2, "lockfiles": ["package-lock.json"],
             "tags": ["v1.0.0"], "latest_tag": "v1.0.0"}
        self.assertEqual(measure.check_canonical(f)["verdict"], measure.VERIFIED)
        f["deps_exact"] = 1
        self.assertEqual(measure.check_canonical(f)["verdict"], measure.BROKEN)


class TestReport(unittest.TestCase):
    def setUp(self):
        self.fx = Fixture()
        self.fx.init_git()
        write(self.fx.root, "app/__init__.py", "")
        write(self.fx.root, "app/core.py", "def add(a, b):\n    return a + b\n")
        write(self.fx.root, "tests/test_core.py",
              "from app.core import add\n\ndef test_add():\n    assert add(1, 2) == 3\n")
        write(self.fx.root, ".github/workflows/ci.yml",
              "jobs:\n  test:\n    steps:\n      - run: python3 -m unittest discover -s tests\n")
        write(self.fx.root, "requirements.txt", "requests==2.31.0\nclick==8.1.7\n")
        write(self.fx.root, ".github/CODEOWNERS", "* @owner\n")
        self.fx.commit()
        self.fx.tag("v1.0.0")

    def tearDown(self):
        self.fx.cleanup()

    def test_code_family_rules_always(self):
        report = measure.measure(self.fx.root)
        self.assertEqual([r["id"] for r in report["rules"]], [1, 2, 3, 4, 5, 6, 8, 9, 10, 11])
        self.assertEqual(sum(report["summary"].values()), 10)

    def test_every_metric_has_one_fix(self):
        report = measure.measure(self.fx.root)
        for rule in report["rules"]:
            self.assertTrue(rule["metrics"], rule["title"])
            for m in rule["metrics"]:
                self.assertTrue(m["fix"].strip(), m["name"])

    def test_execution_verified_on_real_test_repo(self):
        report = measure.measure(self.fx.root)
        rule3 = report["rules"][2]
        self.assertEqual(rule3["verdict"], measure.VERIFIED, rule3["reason"])

    def test_label_replaces_absolute_path(self):
        report = measure.measure(self.fx.root, label="owner/repo@abc123")
        self.assertEqual(report["target"], "owner/repo@abc123")

    def test_json_roundtrip_and_determinism(self):
        first = json.dumps(measure.measure(self.fx.root), ensure_ascii=False, sort_keys=True)
        second = json.dumps(measure.measure(self.fx.root), ensure_ascii=False, sort_keys=True)
        self.assertEqual(first, second)
        self.assertEqual(json.loads(first)["tool"], "measure.py")

    def test_text_lists_all_rules(self):
        text = measure.render_text(measure.measure(self.fx.root))
        for _, _, title in measure.RULES:
            self.assertIn(title, text)
        self.assertIn("الإجمالي", text)



class TestFamilies(unittest.TestCase):
    def setUp(self):
        self.fx = Fixture()
        self.fx.init_git()
        write(self.fx.root, "a.py", "print(1)\n")
        self.fx.commit()

    def tearDown(self):
        self.fx.cleanup()

    def test_four_families_always_present(self):
        report = measure.measure(self.fx.root)
        self.assertEqual([f["id"] for f in report["families"]],
                         ["code", "account", "secrets", "ledger"])
        self.assertEqual([len(f["rules"]) for f in report["families"]], [10, 2, 3, 1])
        self.assertEqual(sum(report["summary_all"].values()), 16)

    def test_code_rules_stay_for_compatibility(self):
        report = measure.measure(self.fx.root)
        self.assertEqual([r["id"] for r in report["rules"]], [1, 2, 3, 4, 5, 6, 8, 9, 10, 11])
        self.assertEqual(sum(report["summary"].values()), 10)

    def test_family_filter(self):
        report = measure.measure(self.fx.root, family="secrets")
        self.assertEqual([f["id"] for f in report["families"]], ["secrets"])
        self.assertEqual(len(report["families"][0]["rules"]), 3)

    def test_ledger_family_filter(self):
        report = measure.measure(self.fx.root, family="ledger")
        self.assertEqual([f["id"] for f in report["families"]], ["ledger"])
        self.assertEqual([r["id"] for r in report["families"][0]["rules"]], [7])
        self.assertEqual(report["families"][0]["rules"][0]["key"], "ledger")

    def test_text_has_all_family_titles(self):
        text = measure.render_text(measure.measure(self.fx.root))
        for title in ("قواعد الكود", "قواعد الحساب", "قواعد الأسرار", "السجل والشاهد"):
            self.assertIn(title, text)


class TestSecretPatterns(unittest.TestCase):
    def test_placeholder_detection(self):
        for v in ("0123456789abcdef0123456789abcdef", "your_api_key_here",
                  "xxxxxxxxxxxx", "<TOKEN>", "changeme123", "fedcba9876543210fedcba9876543210"):
            self.assertTrue(measure.is_placeholder(v), v)
        for v in (FAKE_AWS_KEY, FAKE_GH_TOKEN):
            self.assertFalse(measure.is_placeholder(v), v)

    def test_mask_keeps_edges_only(self):
        m = measure.mask_secret("ghp_abcdefghijklmnop")
        self.assertTrue(m.startswith("ghp_ab"))
        self.assertTrue(m.endswith("mnop"))
        self.assertNotIn("defghijkl", m)

    def test_scan_history_finds_real_and_skips_placeholders(self):
        patch = "\n".join([
            "@@@deadbeefcafe",
            "+++ b/config.py",
            "@@ -0,0 +1,3 @@",
            f"+AWS_KEY = '{FAKE_AWS_KEY}'",
            "+token = '0123456789abcdef0123456789abcdef'",
            "+print(1)",
            "@@@feedface0000",
            "+++ b/other.py",
            "@@ -3,0 +4,1 @@",
            f"+password = '{FAKE_PASSWORD}'",
        ])
        h = measure.scan_history(measure.FakeGit({"log": patch}))
        self.assertTrue(h["available"])
        self.assertEqual(h["commits"], 2)
        rules = {s["rule"] for s in h["secrets"]}
        self.assertIn("aws-access-key-id", rules)
        self.assertIn("assigned-secret", rules)
        self.assertEqual(h["placeholders"], 1)
        self.assertEqual({s["file"] for s in h["secrets"]}, {"config.py", "other.py"})

    def test_scan_history_marks_test_paths(self):
        patch = "\n".join([
            "@@@cafe0001",
            "+++ b/tests/certs/server.key",
            "@@ -0,0 +1,1 @@",
            "+" + FAKE_PEM,
        ])
        h = measure.scan_history(measure.FakeGit({"log": patch}))
        self.assertEqual(len(h["secrets"]), 1)
        self.assertTrue(h["secrets"][0]["test_path"])

    def test_scan_history_truncates(self):
        patch = "@@@a\n+++ b/x.py\n@@ -0,0 +1,1 @@\n+" + "x" * 100 + "\n"
        h = measure.scan_history(measure.FakeGit({"log": patch}), max_bytes=10)
        self.assertTrue(h["truncated"])

    def test_scan_history_without_git(self):
        h = measure.scan_history(measure.FakeGit({}))
        self.assertFalse(h["available"])


class TestAccountChecks(unittest.TestCase):
    def test_owner_two_factor(self):
        self.assertEqual(measure.check_owner_two_factor({}, None)["verdict"], measure.UNKNOWN)
        self.assertEqual(measure.check_owner_two_factor({}, {"two_factor": False})["verdict"], measure.BROKEN)
        self.assertEqual(measure.check_owner_two_factor({}, {"two_factor": True})["verdict"], measure.VERIFIED)

    def test_push_accounts(self):
        self.assertEqual(measure.check_push_accounts_two_factor({}, None)["verdict"], measure.UNKNOWN)
        online = {"two_factor": True, "push_accounts": ["owner"]}
        self.assertEqual(measure.check_push_accounts_two_factor({}, online)["verdict"], measure.VERIFIED)
        online = {"two_factor": True, "push_accounts": ["owner", "friend"], "org_requires_two_factor": True}
        self.assertEqual(measure.check_push_accounts_two_factor({}, online)["verdict"], measure.VERIFIED)
        online = {"two_factor": True, "push_accounts": ["owner", "friend"], "org_requires_two_factor": False}
        self.assertEqual(measure.check_push_accounts_two_factor({}, online)["verdict"], measure.UNKNOWN)
        online = {"two_factor": False, "push_accounts": ["owner"], "org_requires_two_factor": False}
        self.assertEqual(measure.check_push_accounts_two_factor({}, online)["verdict"], measure.BROKEN)


class TestSecretsChecks(unittest.TestCase):
    def test_no_secret_in_history_verdicts(self):
        f = {"is_git": True, "history": {"available": True, "commits": 3, "secrets": [],
                                         "placeholders": 0, "bytes": 10, "truncated": False}}
        self.assertEqual(measure.check_no_secret_in_history(f)["verdict"], measure.VERIFIED)
        f["history"]["secrets"] = [{"rule": "github-token", "file": "a.py", "line": 3,
                                    "commit": "abc123", "sample": "ghp_ab…mnop"}]
        self.assertEqual(measure.check_no_secret_in_history(f)["verdict"], measure.BROKEN)
        f["history"]["secrets"] = []
        f["history"]["truncated"] = True
        self.assertEqual(measure.check_no_secret_in_history(f)["verdict"], measure.UNKNOWN)

    def test_personal_email_rule(self):
        f = {"is_git": True, "authors": ["a@b.c", "1+x@users.noreply.github.com"],
             "personal_emails": ["a@b.c"]}
        self.assertEqual(measure.check_no_personal_email_in_public(f, None)["verdict"], measure.UNKNOWN)
        self.assertEqual(measure.check_no_personal_email_in_public(f, {"private": True})["verdict"],
                         measure.VERIFIED)
        self.assertEqual(measure.check_no_personal_email_in_public(f, {"private": False})["verdict"],
                         measure.BROKEN)
        f["personal_emails"] = []
        self.assertEqual(measure.check_no_personal_email_in_public(f, {"private": False})["verdict"],
                         measure.VERIFIED)

    def test_incident_log_verdicts(self):
        self.assertEqual(measure.check_revoke_before_rewrite({"incidents": None})["verdict"], measure.UNKNOWN)
        ok = [{"title": "x", "revoked": True, "history": "filter-repo"}]
        self.assertEqual(measure.check_revoke_before_rewrite({"incidents": ok})["verdict"], measure.VERIFIED)
        bad = [{"title": "y", "revoked": False, "history": "filter-repo"}]
        self.assertEqual(measure.check_revoke_before_rewrite({"incidents": bad})["verdict"], measure.BROKEN)

    def test_read_incidents_file(self):
        fx = Fixture()
        try:
            write(fx.root, "SECURITY-INCIDENTS.md",
                  "# سجل الحوادث\n\n## 2026-12-20 — توكن في كوميت\n"
                  "- أُلغي من الخدمة: 2026-12-20\n- اتشال من التاريخ: 2026-12-20\n\n"
                  "## 2026-12-21 — مفتاح تاني\n- اتشال من التاريخ: 2026-12-21\n")
            inc = measure.read_incidents(fx.root)
            self.assertEqual(len(inc), 2)
            self.assertTrue(inc[0]["revoked"])
            self.assertFalse(inc[1]["revoked"])
        finally:
            fx.cleanup()

    def test_history_scan_on_real_repo(self):
        fx = Fixture()
        try:
            fx.init_git()
            write(fx.root, "conf.py",
                  'TOKEN = "' + FAKE_GH_TOKEN + '"\n')
            fx.commit("add token")
            write(fx.root, "conf.py", 'TOKEN = "placeholder"\n')
            fx.commit("remove token")
            facts = measure.collect_facts(fx.root)
            self.assertEqual(facts["history"]["commits"], 2)
            self.assertEqual(measure.check_no_secret_in_history(facts)["verdict"], measure.BROKEN)
        finally:
            fx.cleanup()


class TestRulesEightToEleven(unittest.TestCase):
    """القواعد ٨–١١: حالة بتعدّي وحالة بتتكسر، عشان أي تراجع يبان."""

    # ------------------------------------------------ ٨) سلسلة التوريد

    def test_supply_chain_breaks_on_unpinned_action(self):
        fx = Fixture()
        try:
            fx.init_git()
            write(fx.root, ".github/workflows/ci.yml",
                  "jobs:\n  t:\n    steps:\n      - uses: actions/checkout@v4\n")
            fx.commit()
            facts = measure.collect_facts(fx.root)
            r = measure.check_supply_chain(facts)
            self.assertEqual(r["verdict"], measure.BROKEN)
            self.assertIn("actions/checkout@v4", r["reason"])
        finally:
            fx.cleanup()

    def test_supply_chain_passes_when_pinned_and_scorecard_high(self):
        fx = Fixture()
        try:
            fx.init_git()
            sha = "a" * 40
            write(fx.root, ".github/workflows/ci.yml",
                  f"jobs:\n  t:\n    steps:\n      - uses: actions/checkout@{sha}\n")
            fx.commit()
            facts = measure.collect_facts(fx.root)
            scorecard = {"score": 9, "checks": {"Pinned-Dependencies": 10, "Branch-Protection": 10}}
            r = measure.check_supply_chain(facts, scorecard=scorecard)
            self.assertEqual(r["verdict"], measure.VERIFIED)
        finally:
            fx.cleanup()

    # ------------------------------------------------ ٩) حزمة ASVS

    def test_asvs_breaks_on_injection_sink(self):
        fx = Fixture()
        try:
            fx.init_git()
            write(fx.root, "app.py", "import os\nos.system('ls')\n")
            fx.commit()
            facts = measure.collect_facts(fx.root)
            r = measure.check_asvs(facts)
            self.assertEqual(r["verdict"], measure.BROKEN)
            self.assertIn("CWE-78", r["reason"])
        finally:
            fx.cleanup()

    def test_asvs_passes_on_clean_code_and_scoped_workflow(self):
        fx = Fixture()
        try:
            fx.init_git()
            write(fx.root, "app.py", "print('hello')\n")
            write(fx.root, ".github/workflows/ci.yml",
                  "permissions:\n  contents: read\njobs:\n  t:\n    steps:\n      - run: echo hi\n")
            fx.commit()
            facts = measure.collect_facts(fx.root)
            r = measure.check_asvs(facts)
            self.assertEqual(r["verdict"], measure.VERIFIED)
        finally:
            fx.cleanup()

    # ------------------------------------------------ ١٠) الوكيل

    def test_agent_breaks_when_high_impact_action_has_no_approval(self):
        fx = Fixture()
        try:
            fx.init_git()
            write(fx.root, "AGENT.md",
                  "| الفعل | أثر عالي | موافقة | سجل |\n|---|---|---|---|\n"
                  "| نشر الحزمة | نعم | اختيارية | - |\n")
            fx.commit()
            facts = measure.collect_facts(fx.root)
            r = measure.check_agent(facts)
            self.assertEqual(r["verdict"], measure.BROKEN)
            self.assertIn("نشر الحزمة", r["reason"])
        finally:
            fx.cleanup()

    def test_agent_passes_when_every_high_impact_action_is_gated(self):
        fx = Fixture()
        try:
            fx.init_git()
            write(fx.root, "AGENT.md",
                  "| الفعل | أثر عالي | موافقة | سجل |\n|---|---|---|---|\n"
                  "| نشر الحزمة | نعم | مطلوبة دائمًا | publish.log |\n")
            fx.commit()
            facts = measure.collect_facts(fx.root)
            r = measure.check_agent(facts)
            self.assertEqual(r["verdict"], measure.VERIFIED)
        finally:
            fx.cleanup()

    # ------------------------------------------------ ١١) الاسترجاع

    def test_restore_breaks_when_last_restore_failed(self):
        fx = Fixture()
        try:
            fx.init_git()
            now = datetime.now(timezone.utc).isoformat()
            write(fx.root, "RESTORE.log",
                  json.dumps({"ts": now, "ref": "v1.0.0", "result": "fail",
                              "source": "https://gitlab.com/other/mirror.git"}) + "\n")
            fx.commit()
            facts = measure.collect_facts(fx.root)
            r = measure.check_restore(facts)
            self.assertEqual(r["verdict"], measure.BROKEN)
            self.assertIn("فشل", r["reason"])
        finally:
            fx.cleanup()

    def test_restore_passes_on_recent_offsite_success(self):
        fx = Fixture()
        try:
            fx.init_git()
            recent = (datetime.now(timezone.utc) - timedelta(days=3)).isoformat()
            write(fx.root, "RESTORE.log",
                  json.dumps({"ts": recent, "ref": "v1.0.0", "result": "pass",
                              "source": "https://gitlab.com/other/mirror.git"}) + "\n")
            fx.commit()
            facts = measure.collect_facts(fx.root)
            r = measure.check_restore(facts)
            self.assertEqual(r["verdict"], measure.VERIFIED)
        finally:
            fx.cleanup()


class TestLedger(unittest.TestCase):
    """القاعدة ٧: السجل والشاهد والرهن — والشاهد رقم بيتعرض ولا يحكم."""

    def _repo(self, review=None, checksums=None, binary=None, ci=True):
        fx = Fixture()
        fx.init_git()
        write(fx.root, "a.py", "print(1)\n")
        if ci:
            write(fx.root, ".github/workflows/ci.yml",
                  "on: [push, pull_request]\njobs:\n  t:\n    runs-on: ubuntu-latest\n"
                  "    steps:\n      - run: python3 -m unittest discover -s tests\n")
        write(fx.root, "verify.sh", "#!/bin/sh\npython3 -m unittest discover -s tests\n")
        if review is not None:
            write(fx.root, "REVIEW.md", review)
        if binary is not None:
            write(fx.root, binary, b"\x00\x01\x02", binary=True)
        if checksums is not None:
            write(fx.root, "SHA256SUMS", checksums)
        fx.commit("add the first module and its checks")
        return fx

    def _rule7(self, fx):
        report = measure.measure(fx.root)
        ledger = [f for f in report["families"] if f["id"] == "ledger"][0]
        return ledger["rules"][0]

    def _metric(self, rule, name):
        return [m for m in rule["metrics"] if m["name"] == name][0]

    def test_rule_seven_has_the_three_parts(self):
        fx = self._repo()
        try:
            rule = self._rule7(fx)
            self.assertEqual(rule["id"], 7)
            self.assertEqual(rule["key"], "ledger")
            self.assertIn("السجل:", rule["reason"])
            self.assertIn("الشاهد:", rule["reason"])
            self.assertIn("الرهن:", rule["reason"])
        finally:
            fx.cleanup()

    def test_missing_human_review_is_a_number_not_a_verdict(self):
        fx = self._repo()
        try:
            rule = self._rule7(fx)
            self.assertEqual(rule["verdict"], measure.VERIFIED, rule["reason"])
            human = self._metric(rule, "human_witness")
            self.assertEqual(human["value"], 0)
            self.assertEqual(human["unit"], "عدد")
            self.assertIn("0 سطر مراجعة", rule["reason"])
        finally:
            fx.cleanup()

    def test_dated_review_is_counted(self):
        fx = self._repo(review="مراجعة 2026-12-22 — راجعها فلان\n")
        try:
            rule = self._rule7(fx)
            self.assertEqual(self._metric(rule, "human_witness")["value"], 1)
            self.assertIn("1 سطر مراجعة", rule["reason"])
        finally:
            fx.cleanup()

    def test_witness_reads_no_external_source(self):
        fx = self._repo()
        try:
            rule = self._rule7(fx)
            for m in rule["metrics"]:
                self.assertNotIn("--online", m["fix"], m["name"])
                self.assertNotIn("GITHUB_TOKEN", m["fix"], m["name"])
        finally:
            fx.cleanup()

    def test_record_breaks_on_unrecorded_change(self):
        fx = self._repo()
        try:
            write(fx.root, "b.py", "print(2)\n")
            rule = self._rule7(fx)
            self.assertEqual(rule["verdict"], measure.BROKEN)
            self.assertIn("مش مكتوب في السجل", rule["reason"])
        finally:
            fx.cleanup()

    def test_guarantee_breaks_on_binary_without_hash(self):
        fx = self._repo(binary="logo.png")
        try:
            rule = self._rule7(fx)
            self.assertEqual(rule["verdict"], measure.BROKEN)
            self.assertEqual(self._metric(rule, "binaries_without_hash")["value"], 1)
        finally:
            fx.cleanup()

    def test_guarantee_passes_when_hash_is_checked(self):
        fx = self._repo(binary="logo.png")
        try:
            digest = measure.hash_file(os.path.join(fx.root, "logo.png"), "sha256")
            write(fx.root, "SHA256SUMS", f"{digest}  logo.png\n")
            fx.commit("record the fingerprint of the logo")
            rule = self._rule7(fx)
            self.assertEqual(self._metric(rule, "binaries_without_hash")["value"], 0)
            self.assertEqual(self._metric(rule, "checksums_verify_now")["value"], 1)
        finally:
            fx.cleanup()

    def test_no_git_and_no_register_is_not_measurable(self):
        fx = Fixture()
        try:
            write(fx.root, "notes.txt", "hello\n")
            rule = self._rule7(fx)
            self.assertEqual(rule["verdict"], measure.UNKNOWN, rule["reason"])
            self.assertIn("مفيش سجل يتقاس", rule["reason"])
        finally:
            fx.cleanup()


if __name__ == "__main__":
    unittest.main()
