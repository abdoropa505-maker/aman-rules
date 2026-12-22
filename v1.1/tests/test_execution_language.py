#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""قاعدة التحقق بالتشغيل لازم تبقى واعية بلغة المشروع.

الحالة اللي غلّطتنا: tiann/iDroid (C++/Java) طلعت «اتكسرت» لأن الفحص
بيدوّر على استيراد بايثون في الاختبارات، والمشروع مش بايثون أصلًا.
"""

import importlib.util
import os
import shutil
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
MEASURE = os.path.abspath(os.path.join(HERE, "..", "measure.py"))

spec = importlib.util.spec_from_file_location("aman_measure", MEASURE)
aman = importlib.util.module_from_spec(spec)
spec.loader.exec_module(aman)

ENV = {
    "GIT_AUTHOR_NAME": "tester", "GIT_AUTHOR_EMAIL": "t@example.com",
    "GIT_COMMITTER_NAME": "tester", "GIT_COMMITTER_EMAIL": "t@example.com",
}


def write(root, rel, text):
    path = os.path.join(root, rel)
    os.makedirs(os.path.dirname(path) or root, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


def commit(root):
    subprocess.run(["git", "-C", root, "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", root, "commit", "-m", "init"], check=True,
                   capture_output=True, env=dict(os.environ, **ENV))


class ExecutionLanguageTest(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="aman-lang-")
        subprocess.run(["git", "init", "-q", "-b", "main", self.root], check=True)
        self.addCleanup(shutil.rmtree, self.root, True)

    def rule3(self):
        report = aman.measure(self.root)
        return [r for r in report["rules"] if r["id"] == 3][0]

    def test_non_python_project_is_unknown(self):
        write(self.root, "kernel/iokit.cpp", "\n".join(f"int f{i}() {{ return {i}; }}" for i in range(120)) + "\n")
        write(self.root, "app/Main.java", "class Main { }\n")
        write(self.root, "tests/test_helpers.py", "def test_nothing():\n    assert 1\n")
        commit(self.root)
        rule = self.rule3()
        self.assertEqual(rule["verdict"], "unknown")
        share = [m for m in rule["metrics"] if m["name"] == "python_share_pct"][0]["value"]
        self.assertLess(share, 50.0)

    def test_python_project_with_real_tests_is_verified(self):
        write(self.root, "mymod.py", "def add(a, b):\n    return a + b\n")
        write(self.root, "tests/test_mymod.py", "import mymod\n\n\ndef test_add():\n    assert mymod.add(1, 2) == 3\n")
        write(self.root, ".github/workflows/test.yml", "jobs:\n  t:\n    steps:\n      - run: pytest\n")
        commit(self.root)
        self.assertEqual(self.rule3()["verdict"], "verified")

    def test_python_project_with_fake_tests_is_broken(self):
        write(self.root, "mymod.py", "def add(a, b):\n    return a + b\n")
        write(self.root, "tests/test_mymod.py", "def test_fake():\n    assert 1 + 1 == 2\n")
        write(self.root, ".github/workflows/test.yml", "jobs:\n  t:\n    steps:\n      - run: pytest\n")
        commit(self.root)
        self.assertEqual(self.rule3()["verdict"], "broken")


if __name__ == "__main__":
    unittest.main()
