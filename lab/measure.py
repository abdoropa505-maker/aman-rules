#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""measure.py — أداة قياس لقاعدة واحدة: السجل المكتوب والشاهد (البقرة ٢:٢٨٢–٢٨٣).

    python3 measure.py <مسار>            جدول نصي للإنسان
    python3 measure.py <مسار> --json     نفس القياس للماكينة
    python3 measure.py <مسار> --label X  اسم بديل للهدف في التقرير

بايثون 3 القياسي بس. مفيش شبكة، ومفيش أي حزمة خارجية.

عقد المخرَج هو نفسه عقد measure.py في مستودع aman-rules: نفس المفاتيح
(tool/version/target/rules/summary)، ونفس الأحكام verified/broken/unknown،
ونفس شكل كل قاعدة (id/key/title/verdict/reason/metrics) وكل رقم
(name/value/unit/fix/note). عشان الأرقام تبقى قابلة للمقارنة بين الريبوهين.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys

VERSION = "1.0.0"

VERIFIED, BROKEN, UNKNOWN = "verified", "broken", "unknown"
VERDICT_AR = {VERIFIED: "اتحققت", BROKEN: "اتكسرت", UNKNOWN: "مش قابلة للقياس"}

RULE_ID = 7
RULE_KEY = "ledger"
RULE_TITLE = "السجل المكتوب والشاهد (٢:٢٨٢–٢٨٣)"

SKIP_DIRS = {
    ".git", "node_modules", "__pycache__", ".venv", "venv", "env", ".tox",
    ".mypy_cache", ".pytest_cache", "dist", "build", "target", ".next",
    ".nuxt", "vendor", "site-packages", ".idea", ".vscode", "Pods", ".gradle",
}

BINARY_EXT = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip", ".gz",
    ".tgz", ".7z", ".rar", ".apk", ".aab", ".jar", ".so", ".dll", ".exe",
    ".dylib", ".bin", ".dat", ".wav", ".mp3", ".ogg", ".mp4", ".mov", ".webm",
    ".ttf", ".otf", ".woff", ".woff2", ".fbx", ".unity3d", ".asset", ".psd",
    ".xlsx", ".docx", ".pptx", ".blend", ".pkl", ".pt", ".onnx",
}

CHECKSUM_RE = re.compile(
    r"(?i)^(sha256sums(\.txt)?|sha1sums(\.txt)?|checksums?(\.txt|\.sha256)?|.*\.(sha256|sha1|md5|sha512))$"
)
REGISTER_RE = re.compile(
    r"(?i)^(index|register|registry|manifest|files|contents|فهرس|سجل|دفتر)([-_.].*)?\.(md|txt|csv|json|tsv)$"
)
REVIEW_RE = re.compile(r"(?i)(review|signoff|sign-off|sign_off|approv|attest|audit|مراجعة|توقيع|إقرار)")
CI_PATHS = (
    ".github/workflows/", ".gitlab-ci.yml", ".travis.yml", "azure-pipelines.yml",
    "Jenkinsfile", ".circleci/config.yml", "bitbucket-pipelines.yml",
    ".drone.yml", "appveyor.yml", ".buildkite/pipeline.yml",
)
VERIFIER_NAMES = re.compile(r"(?i)^(verify|check|audit|selfcheck)([-_.].*)?\.(py|sh|bash)$")
RUNNER_RE = re.compile(
    r"(?i)\b(pytest|py\.test|unittest|tox|nox|npm\s+(run\s+)?test|yarn\s+test"
    r"|go\s+test|cargo\s+test|mvn\s+test|gradle\s+test|rspec|phpunit|dotnet\s+test)\b"
)
CHECKSUM_RUN_RE = re.compile(
    r"(?i)(sha256sum\s+(-c|--check)|shasum\s+-a\s*256\s+-c|Get-FileHash|b3sum\s+-c)"
)
DATE_RE = re.compile(r"\b(20\d\d[-/]\d{1,2}[-/]\d{1,2}|\d{1,2}[-/]\d{1,2}[-/]20\d\d)\b")
BAD_SUBJECTS = {
    "update", "updates", "fix", "fixes", "wip", "test", "tmp", "temp",
    "changes", "change", "edit", "edits", "commit", ".", "-", "",
}


# ---------------------------------------------------------------- git access


class Git:
    """غلاف رفيع حوالين git، عشان الاختبارات تحقن مخرجات مزيفة."""

    def __init__(self, root):
        self.root = root

    def __call__(self, *args):
        try:
            p = subprocess.run(
                ["git", "-C", self.root] + list(args),
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                encoding="utf-8", errors="replace", timeout=120,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        if p.returncode != 0:
            return None
        return p.stdout

    def lines(self, *args):
        out = self(*args)
        if out is None:
            return None
        return [l for l in out.splitlines() if l.strip()]


class FakeGit:
    """git مزيف للاختبارات: خريطة (وسائط) → مخرجات."""

    def __init__(self, table):
        self.table = table

    def __call__(self, *args):
        key = " ".join(args)
        if key in self.table:
            return self.table[key]
        return self.table.get(args[0] if args else "", None)

    def lines(self, *args):
        out = self(*args)
        if out is None:
            return None
        return [l for l in out.splitlines() if l.strip()]


# ------------------------------------------------------------- file walking


def iter_files(root):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for fn in sorted(filenames):
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            yield full, rel


def read_text(path, limit=400_000):
    try:
        with open(path, "rb") as fh:
            data = fh.read(limit)
    except OSError:
        return ""
    if b"\x00" in data[:8192]:
        return ""
    return data.decode("utf-8", errors="replace")


def is_binary(path, rel):
    ext = os.path.splitext(rel)[1].lower()
    try:
        with open(path, "rb") as fh:
            head = fh.read(8192)
    except OSError:
        return False
    if b"\x00" in head:
        return True
    return ext in BINARY_EXT and bool(head)


def parse_checksums(text):
    """(اسم الملف, البصمة) لكل سطر في ملف بصمات."""
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = re.match(r"^([0-9a-fA-F]{32,128})\s+\*?(.+)$", line)
        if m:
            out.append((m.group(2).strip().replace("\\", "/"), m.group(1).lower()))
    return out


def algo_of(digest):
    return {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}.get(len(digest), "sha256")


def hash_file(path, algo):
    h = hashlib.new(algo)
    try:
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
    except OSError:
        return None
    return h.hexdigest()


# ------------------------------------------------------------ fact collector


def collect_facts(root, git=None):
    git = git or Git(root)
    facts = {"root": root, "is_git": False}
    if git("rev-parse", "--is-inside-work-tree") is not None:
        facts["is_git"] = True

    facts["commits_total"] = 0
    facts["roots"] = 0
    facts["shallow"] = False
    facts["subjects"] = []
    facts["unrecorded"] = 0
    if facts["is_git"]:
        facts["shallow"] = (git("rev-parse", "--is-shallow-repository") or "").strip() == "true"
        parents = git.lines("rev-list", "--parents", "HEAD") or []
        facts["commits_total"] = len(parents)
        facts["roots"] = sum(1 for line in parents if len(line.split()) == 1)
        facts["subjects"] = git.lines("log", "--format=%s") or []
        facts["unrecorded"] = len(git.lines("status", "--porcelain") or [])

    files, binaries, checksum_files, registers, reviews = [], [], [], [], []
    ci_text = ""
    verifier_text = ""
    for full, rel in iter_files(root):
        base = os.path.basename(rel)
        files.append(rel)
        if CHECKSUM_RE.match(base):
            checksum_files.append(rel)
            continue
        if REGISTER_RE.match(base):
            registers.append(rel)
        if REVIEW_RE.search(base) and base.lower().endswith((".md", ".txt", ".csv", ".json")):
            reviews.append(rel)
        if rel.startswith(CI_PATHS) or base in CI_PATHS:
            ci_text += read_text(full) + "\n"
        if VERIFIER_NAMES.match(base) or base in (
            "Makefile", "makefile", "tox.ini", "noxfile.py", "package.json", "run.sh"
        ):
            verifier_text += read_text(full) + "\n"
        if is_binary(full, rel):
            binaries.append(rel)

    facts["files"] = files
    facts["file_count"] = len(files)
    facts["binaries"] = sorted(binaries)
    facts["checksum_files"] = sorted(checksum_files)
    facts["registers"] = sorted(registers)
    facts["reviews"] = sorted(reviews)
    facts["ci_text"] = ci_text
    facts["verifier_text"] = verifier_text

    entries, mismatched, missing = [], [], []
    for rel in checksum_files:
        for name, digest in parse_checksums(read_text(os.path.join(root, rel))):
            entries.append((rel, name, digest))
            path = os.path.join(root, name)
            if not os.path.isfile(path):
                missing.append(name)
                continue
            actual = hash_file(path, algo_of(digest))
            if actual is not None and actual != digest:
                mismatched.append(name)
    facts["checksum_entries"] = len(entries)
    facts["checksums_mismatched"] = sorted(set(mismatched))
    facts["checksums_missing"] = sorted(set(missing))
    covered = {n for _, n, _ in entries}
    facts["binaries_unhashed"] = sorted(
        b for b in binaries if b not in covered and os.path.basename(b) not in covered
    )

    register_text = "\n".join(read_text(os.path.join(root, r)) for r in registers)
    ledger_files = set(registers) | set(checksum_files)
    covered_total = [rel for rel in files if rel not in ledger_files]
    listed = 0
    for rel in covered_total:
        if rel in register_text or os.path.basename(rel) in register_text:
            listed += 1
    facts["register_listed"] = listed
    facts["register_total"] = len(covered_total)

    facts["ci_present"] = bool(ci_text.strip())
    facts["ci_on_change"] = bool(
        re.search(r"(?i)\b(push|pull_request|pull-request|merge_request|branches)\b", ci_text)
    )
    facts["ci_checks_hashes"] = bool(CHECKSUM_RUN_RE.search(ci_text))
    names = "\n".join(os.path.basename(f) for f in files)
    facts["verifier_present"] = bool(
        VERIFIER_NAMES.search(names)
        or RUNNER_RE.search(verifier_text)
        or CHECKSUM_RUN_RE.search(verifier_text)
        or RUNNER_RE.search(ci_text)
        or CHECKSUM_RUN_RE.search(ci_text)
    )
    facts["review_dated"] = any(DATE_RE.search(read_text(os.path.join(root, r))) for r in reviews)
    return facts


# ------------------------------------------------------------------- checks


def metric(name, value, unit, fix, note=""):
    m = {"name": name, "value": value, "unit": unit, "fix": fix}
    if note:
        m["note"] = note
    return m


def result(verdict, reason, metrics):
    return {
        "id": RULE_ID, "key": RULE_KEY, "title": RULE_TITLE,
        "verdict": verdict, "reason": reason, "metrics": metrics,
    }


def good_subject(subject):
    s = subject.strip()
    return len(s) >= 15 and s.lower() not in BAD_SUBJECTS


def check_ledger(f):
    """السجل: كل عملية مكتوبة، صغيرها وكبيرها، والكتابة تنفع كسجل."""
    total = f["commits_total"]
    good = sum(1 for s in f["subjects"] if good_subject(s))
    ratio = round(100.0 * good / total, 1) if total else 0.0
    chain = bool(f["is_git"] and not f["shallow"] and total > 0 and f["roots"] == 1)
    cov = round(100.0 * f["register_listed"] / f["register_total"], 1) if f["register_total"] else 0.0
    ms = [
        metric("recorded_entries", total, "عدد", "git log --oneline | wc -l"),
        metric("unrecorded_changes", f["unrecorded"], "عدد",
               "git add -A && git commit -m '<ايه اللي اتغير وليه>'"),
        metric("chain_append_only", 1 if chain else 0, "0/1",
               "متعملش rebase ولا amend على فرع مشترك: ادفع كوميت جديد بدل تعديل القديم",
               note="clone سطحي: السلسلة مش مقروءة" if f["is_git"] and f["shallow"] else ""),
        metric("message_quality_ratio", ratio, "٪",
               "اكتب في سطر الكوميت ايه اللي اتغير، مش 'update'"),
        metric("register_coverage", cov, "٪",
               "اكتب دفتر فهرس (INDEX.md) فيه كل ملف بالاسم والتاريخ",
               note="" if f["registers"] else "مفيش دفتر: في مستودع git السجل هو الكوميتات"),
    ]
    if not f["is_git"] and not f["registers"]:
        return result(UNKNOWN, "مفيش سجل يتقاس: مش مستودع git ومفيش دفتر فهرس بأسماء الملفات", ms)
    if f["is_git"] and total == 0:
        return result(UNKNOWN, "المستودع بلا كوميتات: مفيش سجل مكتوب", ms)
    problems = []
    if f["is_git"] and f["unrecorded"]:
        problems.append(f"{f['unrecorded']} تغيير في الشجرة مش مكتوب في السجل")
    if f["is_git"] and not chain and not f["shallow"]:
        problems.append(f"سلسلة الكوميتات مش سلسلة واحدة (جذور: {f['roots']})، فالسجل مش ملحق فقط")
    if f["is_git"] and total and ratio < 80.0:
        problems.append(f"{total - good} من {total} كوميت رسالته متقولش ايه اللي اتغير")
    if f["registers"] and cov < 90.0:
        problems.append(f"الدفتر بيغطي {cov}٪ من الملفات: فيه ملفات مش مكتوبة")
    if problems:
        return result(BROKEN, "، ".join(problems), ms)
    if f["is_git"]:
        return result(VERIFIED,
                      f"{total} عملية مكتوبة في سلسلة واحدة ملحقة فقط، و{ratio}٪ منها بتقول ايه اللي اتغير",
                      ms)
    return result(VERIFIED, f"دفتر فهرس بيغطي {cov}٪ من {f['register_total']} ملف", ms)


def check_witness(f):
    """الشاهد: طرف تاني يشوف الشغل ويتحقق منه، مش الكاتب نفسه."""
    machine = 1 if (f["ci_present"] and f["ci_on_change"]) else 0
    human = 1 if f["review_dated"] else 0
    ms = [
        metric("ci_configs", 1 if f["ci_present"] else 0, "0/1",
               "أضف .github/workflows/ci.yml يشتغل على push"),
        metric("machine_witness", machine, "0/1",
               "خلي الـCI يشتغل على push/pull_request، مش يدوي بس"),
        metric("verifier_entry_point", 1 if f["verifier_present"] else 0, "0/1",
               "أضف verify.sh (أو make check) يشغّل الفحص من غير ما الكاتب موجود"),
        metric("human_witness", human, "0/1",
               "سجّل مراجعة بتاريخ واسم في REVIEW.md أو approvals/"),
    ]
    if not f["files"]:
        return result(UNKNOWN, "المجلد فاضي: مفيش شغل عشان حد يشهد عليه", ms)
    if machine and human and f["verifier_present"]:
        return result(VERIFIED, "شاهد آلي (CI على كل تغيير) + فحص بأمر واحد + سجل مراجعة بتاريخ", ms)
    problems = []
    if not f["ci_present"]:
        problems.append("مفيش CI: مفيش شاهد آلي")
    elif not f["ci_on_change"]:
        problems.append("فيه CI بس مش بيشتغل على التغييرات")
    if not f["verifier_present"]:
        problems.append("مفيش فحص يقدر حد تاني يشغّله بأمر واحد")
    if not f["review_dated"] and machine and f["verifier_present"]:
        # الشاهد الآلي مقروء، والبشري ساكن عند المستضيف: الحكم «مش مقاسة» مش «اتكسرت».
        return result(UNKNOWN,
                      "شاهد آلي موجود وفحص بأمر واحد، لكن مفيش سجل مراجعة بشرية داخل المستودع: "
                      "مراجعة الـPR بتتقرا من المستضيف مش من هنا", ms)
    if not f["review_dated"]:
        problems.append("مفيش سجل مراجعة بتاريخ داخل المستودع")
    return result(BROKEN, "، ".join(problems), ms)


def check_guarantee(f):
    """الرهن: ضمان محفوظ يحسم الخلاف لما الشاهد ما يبقاش متاح."""
    n_hash = len(f["checksum_files"])
    verify_ok = 1 if (n_hash and not f["checksums_mismatched"] and not f["checksums_missing"]) else 0
    enforced = 1 if (n_hash and (f["ci_checks_hashes"] or CHECKSUM_RUN_RE.search(f["verifier_text"]))) else 0
    ms = [
        metric("binaries", len(f["binaries"]), "عدد", "git ls-files | xargs file | grep -i binary"),
        metric("binaries_without_hash", len(f["binaries_unhashed"]), "عدد",
               "sha256sum <file> >> SHA256SUMS"),
        metric("checksum_files", n_hash, "عدد", "sha256sum -c SHA256SUMS"),
        metric("checksums_verify_now", verify_ok, "0/1", "sha256sum -c SHA256SUMS"),
        metric("checksums_enforced", enforced, "0/1",
               "خلي الـCI أو verify.sh يشغّل sha256sum -c SHA256SUMS"),
    ]
    if not f["binaries"] and not n_hash:
        return result(VERIFIED, "مفيش أصول ثنائية محفوظة، فمفيش حاجة محتاجة رهن", ms)
    problems = []
    if f["binaries_unhashed"]:
        sample = "، ".join(f["binaries_unhashed"][:3])
        more = "…" if len(f["binaries_unhashed"]) > 3 else ""
        problems.append(f"{len(f['binaries_unhashed'])} أصل ثنائي من غير بصمة ({sample}{more})")
    if f["checksums_mismatched"]:
        problems.append(f"{len(f['checksums_mismatched'])} ملف بصمته مش مطابقة: الضمان اتكسر")
    if f["checksums_missing"]:
        problems.append(f"{len(f['checksums_missing'])} ملف مذكور في البصمات ومش موجود")
    if n_hash and not enforced:
        problems.append("البصمات موجودة بس محدش بيشيكها (لا CI ولا سكربت)")
    if problems:
        return result(BROKEN, "، ".join(problems), ms)
    return result(VERIFIED, f"{f['checksum_entries']} بصمة مطابقة دلوقتي وبتتشيك آليًا", ms)


# ------------------------------------------------------------------ measure


PARTS = ("السجل", "الشاهد", "الرهن")


def combine(parts):
    """قاعدة واحدة من تلات أجزاء: الحكم للأسوأ، والسبب بيقول أي جزء وقع."""
    verdicts = [p["verdict"] for p in parts]
    if BROKEN in verdicts:
        verdict = BROKEN
    elif UNKNOWN in verdicts:
        verdict = UNKNOWN
    else:
        verdict = VERIFIED
    bits = []
    for label, part in zip(PARTS, parts):
        if part["verdict"] == VERIFIED:
            bits.append(f"{label}: {part['reason']}")
        elif part["verdict"] == BROKEN:
            bits.append(f"{label}: {part['reason']}")
        else:
            bits.append(f"{label}: مش مقاسة — {part['reason']}")
    metrics = []
    for part in parts:
        metrics.extend(part["metrics"])
    return result(verdict, " | ".join(bits), metrics)


def measure(root, git=None, label=None):
    facts = collect_facts(root, git=git)
    rule = combine([check_ledger(facts), check_witness(facts), check_guarantee(facts)])
    results = [rule]
    counts = {VERIFIED: 0, BROKEN: 0, UNKNOWN: 0}
    for r in results:
        counts[r["verdict"]] += 1
    return {
        "tool": "measure.py",
        "version": VERSION,
        "target": label or os.path.abspath(root),
        "rules": results,
        "summary": {
            "verified": counts[VERIFIED],
            "broken": counts[BROKEN],
            "unknown": counts[UNKNOWN],
        },
    }


def render_text(report):
    out = []
    out.append(f"القاعدة السابعة — {report['target']}")
    out.append(f"measure.py {report['version']}")
    out.append("")
    out.append("  #  القاعدة".ljust(40) + "الحكم")
    for r in report["rules"]:
        head = f"  {r['id']}  {r['title']}"
        out.append(head.ljust(40) + VERDICT_AR[r["verdict"]])
    s = report["summary"]
    out.append("")
    out.append(f"الإجمالي: اتحققت {s['verified']} · اتكسرت {s['broken']} · مش قابلة للقياس {s['unknown']}")
    out.append("")
    out.append("التفاصيل وأمر الإصلاح لكل رقم")
    for r in report["rules"]:
        out.append(f"{r['id']}) {r['title']} — {VERDICT_AR[r['verdict']]}")
        out.append(f"   السبب: {r['reason']}")
        for m in r["metrics"]:
            note = f" ({m['note']})" if m.get("note") else ""
            out.append(f"   {m['name']} = {m['value']} {m['unit']}{note}")
            out.append(f"      → {m['fix']}")
    return "\n".join(out)


def main(argv=None):
    ap = argparse.ArgumentParser(description="أداة قياس لقاعدة واحدة: السجل المكتوب والشاهد")
    ap.add_argument("path", nargs="?", default=".", help="مسار المشروع")
    ap.add_argument("--json", action="store_true", help="مخرَج للماكينة")
    ap.add_argument("--label", default=None, help="اسم بديل للهدف في التقرير (عشان المخرجات تفضل ثابتة)")
    args = ap.parse_args(argv)

    root = args.path
    if not os.path.isdir(root):
        sys.stderr.write(f"مفيش مسار بالاسم ده: {root}\n")
        return 2

    report = measure(root, label=args.label)
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True))
    else:
        print(render_text(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
