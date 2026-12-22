#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""measure.py — أداة قياس واحدة لتلات عائلات قواعد، على أي مشروع.

    python3 measure.py <مسار>                  جدول نصي للإنسان، تلات عائلات
    python3 measure.py <مسار> --json           نفس القياس للماكينة
    python3 measure.py <مسار> --family secrets عائلة واحدة بس
    python3 measure.py <مسار> --only KEY       قاعدة واحدة بمفتاحها (تتكرر)
    python3 measure.py <مسار> --online         + قراءة الحساب وظهور المستودع من GitHub
    python3 measure.py <مسار> --restore-test   استرجاع حقيقي من الـremote، وبيتسجل في RESTORE.log

العائلات: قواعد الكود (١٠) · قواعد الحساب (٢) · قواعد الأسرار (٣).
بايثون 3 القياسي بس. مفيش شبكة في التشغيل الافتراضي.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone

VERSION = "1.2.0"

VERIFIED, BROKEN, UNKNOWN = "verified", "broken", "unknown"
VERDICT_AR = {VERIFIED: "اتحققت", BROKEN: "اتكسرت", UNKNOWN: "مش قابلة للقياس"}

RULES = [
    (1, "multiplicity", "تكرار مستقل من أول يوم"),
    (2, "attribution", "توقيع الكوميتات ونسبتها لمؤلفيها"),
    (3, "execution", "التحقق بالتشغيل"),
    (4, "canonical", "نسخة مرجعية واحدة مثبتة"),
    (5, "original", "بصمة لكل ملف ثنائي"),
    (6, "authorization", "إذن النشر"),
    (8, "supply_chain", "درجة سلسلة التوريد"),
    (9, "asvs_pack", "فحص المدخلات والصلاحيات والتسجيل"),
    (10, "agent", "أفعال الوكيل معلنة ومحتاجة موافقة"),
    (11, "restore", "نسخة احتياطية ما اتجرّبتش مش نسخة"),
]

# عنوان كل قاعدة بمفتاحها: عشان ما فيش نص بيتكرر في الكود
RULE_TITLES = {key: title for _, key, title in RULES}

# عائلة الحساب: مصدرها فحص الأسرار اللي اتعمل على مستودعاته في ٢٠ ديسمبر ٢٠٢٦،
# اللي لقى إن الحساب اللي شايل النسخ الاحتياطية مفيهوش عامل تاني (2FA).
ACCOUNT_RULES = [
    (1, "owner_two_factor", "الحساب اللي شايل الشغل عليه عاملين"),
    (2, "push_accounts_two_factor", "كل حساب يقدر يدفع على المستودع عليه عاملين"),
]

# عائلة الأسرار: مصدرها نفس الفحص — صفر أسرار في ٢١ مستودع، وإيميله الشخصي
# ظاهر كمؤلف في مستودعين علنيين، وقاعدة الإلغاء قبل إعادة كتابة التاريخ.
SECRET_RULES = [
    (1, "no_secret_in_history", "مفيش سر في تاريخ الكوميتات"),
    (2, "no_personal_email_in_public", "مفيش إيميل شخصي كمؤلف في مستودع علني"),
    (3, "revoke_before_rewrite", "إلغاء السر قبل إعادة كتابة التاريخ"),
]

FAMILY_CODE = "code"
FAMILY_ACCOUNT = "account"
FAMILY_SECRETS = "secrets"
FAMILY_LEDGER = "ledger"

FAMILIES = [
    (FAMILY_CODE, "قواعد الكود"),
    (FAMILY_ACCOUNT, "قواعد الحساب"),
    (FAMILY_SECRETS, "قواعد الأسرار"),
    (FAMILY_LEDGER, "السجل والشاهد"),
]

FAMILY_TITLES = dict(FAMILIES)

# English names for the same rules, for machine output and for readers of the English docs.
RULE_TITLES_EN = {
    "multiplicity": "Independent redundancy from day one",
    "attribution": "Every commit signed and attributed",
    "execution": "Verified by execution",
    "canonical": "One canonical pinned version",
    "original": "Fingerprinted artifacts",
    "authorization": "Release authorization",
    "supply_chain": "Supply-chain score",
    "asvs_pack": "Input, authorization and logging checks",
    "agent": "Agent actions declared and gated",
    "restore": "An untested backup is not a backup",
}

ACCOUNT_TITLES_EN = {
    "owner_two_factor": "Work-bearing accounts use two-factor",
    "push_accounts_two_factor": "Every push-capable account uses two-factor",
}

LEDGER_TITLES = {"ledger": "السجل المكتوب والشاهد"}
LEDGER_TITLES_EN = {"ledger": "The written record and the witness"}

SECRET_TITLES_EN = {
    "no_secret_in_history": "No secret in commit history",
    "no_personal_email_in_public": "No personal email as author in a public repository",
    "revoke_before_rewrite": "Revoke the secret before rewriting history",
}

TITLES_EN = {}
TITLES_EN.update(RULE_TITLES_EN)
TITLES_EN.update(ACCOUNT_TITLES_EN)
TITLES_EN.update(SECRET_TITLES_EN)
TITLES_EN.update(LEDGER_TITLES_EN)

FAMILY_TITLES_EN = {
    FAMILY_CODE: "code rules",
    FAMILY_ACCOUNT: "account rules",
    FAMILY_SECRETS: "secrets rules",
    FAMILY_LEDGER: "the record and the witness",
}

# --------------------------------------------------------------- secret scan

SECRET_PATTERNS = [
    ("private-key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----")),
    ("aws-access-key-id", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("aws-secret-key", re.compile(
        r"(?i)(?:aws_secret_access_key|aws_secret)[^\n]{0,40}?[=:]\s*['\"]?[A-Za-z0-9/+=]{40}")),
    ("github-token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("openai-key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}")),
    ("anthropic-key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}")),
    ("stripe-key", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{20,}")),
    ("slack-token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}")),
    ("telegram-bot-token", re.compile(r"\b[0-9]{8,10}:[A-Za-z0-9_-]{35}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}")),
    ("huggingface-token", re.compile(r"\bhf_[A-Za-z0-9]{30,}")),
    ("groq-key", re.compile(r"\bgsk_[A-Za-z0-9]{40,}")),
    ("connection-string", re.compile(
        r"(?i)\b(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis|amqp|mssql)"
        r"://[^\s\"'<>]{0,40}:[^\s\"'<>@]{3,}@")),
    ("assigned-secret", re.compile(
        r"(?i)(?:api[_-]?key|apikey|secret[_-]?key|access[_-]?token|auth[_-]?token"
        r"|client[_-]?secret|password|passwd|pwd|token|secret)\b\s*[:=]\s*[\"'][^\"'\s]{8,}[\"']")),
    ("bearer-token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{25,}")),
]

PLACEHOLDER_WORDS = (
    "example", "sample", "dummy", "placeholder", "changeme", "change_me", "your_",
    "your-", "xxxx", "todo", "redacted", "fake", "<your", "...", "test-key", "testkey",
)

HISTORY_CAP_BYTES = 60_000_000
INCIDENT_FILE = "SECURITY-INCIDENTS.md"
NOREPLY_RE = re.compile(r"(?i)(users\.noreply\.github\.com|noreply@|no-reply@)")

SKIP_DIRS = {
    ".git", "node_modules", "__pycache__", ".venv", "venv", "env", ".tox",
    ".mypy_cache", ".pytest_cache", "dist", "build", "target", ".next",
    ".nuxt", "vendor", "site-packages", ".idea", ".vscode", "Pods", ".gradle",
}

CODE_EXT = {
    ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".go", ".rs", ".java",
    ".kt", ".rb", ".php", ".c", ".h", ".cc", ".cpp", ".cs", ".swift", ".sh", ".lua",
}

BINARY_EXT = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip", ".gz",
    ".tgz", ".7z", ".rar", ".apk", ".aab", ".jar", ".so", ".dll", ".exe",
    ".dylib", ".bin", ".dat", ".wav", ".mp3", ".ogg", ".mp4", ".mov", ".webm",
    ".ttf", ".otf", ".woff", ".woff2", ".fbx", ".unity3d", ".asset", ".psd",
    ".xlsx", ".docx", ".pptx", ".blend", ".pkl", ".pt", ".onnx",
}

TEST_FILE_RE = re.compile(
    r"(^test_.*\.py$)|(.*_test\.py$)|(.*\.test\.[jt]sx?$)|(.*\.spec\.[jt]sx?$)"
    r"|(^tests?\.py$)"
)
LOCKFILE_NAMES = {
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock",
    "Pipfile.lock", "Cargo.lock", "go.sum", "Gemfile.lock", "composer.lock",
    "uv.lock", "pdm.lock", "requirements.lock", "mix.lock", "pubspec.lock",
    "bun.lockb", "packages.lock.json",
}
CHECKSUM_RE = re.compile(
    r"(?i)^(sha256sums(\.txt)?|sha1sums(\.txt)?|checksums?(\.txt|\.sha256)?|.*\.(sha256|sha1|md5|sha512))$"
)
REQ_FILE_RE = re.compile(r"(?i)^(requirements.*\.txt|constraints.*\.txt)$")

# ---- ثوابت قواعد ٨–١١ (من برانش rules-7-11) ----

SECRET_ALLOW_FILE = ".secrets-allow"

CWE_ALLOW_FILE = ".cwe-allow"

CWE_SINKS = [
    ("CWE-78 shell=True", re.compile(r"subprocess\.[A-Za-z_]+\([^)\n]*shell\s*=\s*True")),
    ("CWE-78 os.system", re.compile(r"\bos\.system\s*\(")),
    ("CWE-78 os.popen", re.compile(r"\bos\.popen\s*\(")),
    ("CWE-95 eval", re.compile(r"(?<![\w.])eval\s*\(")),
    ("CWE-95 exec", re.compile(r"(?<![\w.])exec\s*\(")),
    ("CWE-502 pickle", re.compile(r"\bpickle\.loads?\s*\(")),
    ("CWE-502 yaml.load", re.compile(r"\byaml\.load\s*\((?!\s*[^)\n]*Loader\s*=\s*(?:yaml\.)?(?:CSafe|Safe)Loader)")),
    ("CWE-89 SQL f-string", re.compile(r"\.execute\s*\(\s*f[\"']")),
    ("CWE-79 innerHTML", re.compile(r"\.innerHTML\s*=")),
    ("CWE-79 dangerouslySetInnerHTML", re.compile(r"dangerouslySetInnerHTML\s*=\s*\{")),
    ("CWE-78 child_process.exec", re.compile(r"child_process\.exec\s*\(")),
    ("CWE-95 new Function", re.compile(r"\bnew\s+Function\s*\(")),
]

LOG_SECRET_RE = re.compile(
    r"(?i)\b(?:print|log|logger\.\w+|logging\.\w+|console\.log|console\.error|sys\.stderr\.write)\s*\("
    r"[^)\n]*\b(?:password|passwd|secret|api_key|apikey|token|cvv|private_key|session_id)\b"
)

AGENT_POLICY_FILE = "AGENT.md"

HIGH_IMPACT_PATTERNS = [
    ("force-push", re.compile(r"git\s+push\s+[^\n|;&]*(?:--force(?:-with-lease)?\b|\s-f\b)")),
    ("rm-rf", re.compile(r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\b|\brm\s+-[a-zA-Z]*f[a-zA-Z]*r[a-zA-Z]*\b")),
    ("pipe-to-shell", re.compile(r"curl[^|\n]*\|\s*(?:ba|z|da)?sh\b")),
    ("publish-package", re.compile(r"\b(?:npm|yarn|pnpm)\s+publish\b|\btwine\s+upload\b")),
    ("release-create", re.compile(r"\bgh\s+release\s+create\b")),
    ("docker-push", re.compile(r"\bdocker\s+push\b")),
    ("kubectl-delete", re.compile(r"\bkubectl\s+delete\b")),
    ("drop-table", re.compile(r"(?i)\bdrop\s+table\b")),
    ("delete-from", re.compile(r"(?i)\bdelete\s+from\b")),
]

RESTORE_LOG_FILE = "RESTORE.log"

RESTORE_MAX_AGE_DAYS = 90

USES_RE = re.compile(r"uses:\s*([^\s#]+)")

SHA_RE = re.compile(r"@[0-9a-f]{40}$")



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


def host_of(url):
    """اسم المستضيف من عنوان remote."""
    if not url:
        return ""
    u = url.strip()
    m = re.match(r"^[a-z+]+://([^/@]+@)?([^/:]+)", u, re.I)
    if m:
        return m.group(2).lower()
    m = re.match(r"^([^/@]+@)?([^/:]+):", u)
    if m:
        return m.group(2).lower()
    return ""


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
    """أسماء الملفات المذكورة في ملف بصمات."""
    names = set()
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = re.match(r"^[0-9a-fA-F]{32,128}\s+\*?(.+)$", line)
        if m:
            names.add(m.group(1).strip().replace("\\", "/"))
    return names


# ---------------------------------------------------------- dependency pins


def specs_from_requirements(text):
    out = []
    for raw in text.splitlines():
        s = raw.split("#")[0].strip()
        if not s or s.startswith("-"):
            continue
        s = s.split(";")[0].strip()
        m = re.match(r"^([A-Za-z0-9_.\-]+)(\[[^\]]*\])?\s*(.*)$", s)
        if not m:
            continue
        name, _, rest = m.group(1), m.group(2), m.group(3).strip()
        if not rest:
            out.append((name, False, "بدون نسخة"))
            continue
        exact = bool(re.match(r"^==\s*[0-9]", rest))
        out.append((name, exact, rest))
    return out


def specs_from_package_json(text):
    out = []
    try:
        data = json.loads(text)
    except ValueError:
        return out
    for section in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
        block = data.get(section)
        if not isinstance(block, dict):
            continue
        for name in sorted(block):
            spec = str(block[name]).strip()
            exact = bool(re.match(r"^(=?v?\d)", spec))
            out.append((name, exact, spec))
    return out


def specs_from_pyproject(text):
    out = []
    for m in re.finditer(r'"([A-Za-z0-9_.\-]+\[[^\]]*\][^"]*|[A-Za-z0-9_.\-]+\s*[<>=!~][^"]*)"', text):
        for spec in specs_from_requirements(m.group(1)):
            out.append(spec)
    for m in re.finditer(r'(?m)^([A-Za-z0-9_.\-]+)\s*=\s*"([^"]+)"', text):
        name, spec = m.group(1), m.group(2).strip()
        if name.lower() in ("python", "version", "name", "description", "readme", "license", "authors"):
            continue
        if re.match(r"^[\^~]|^[<>]=?", spec):
            out.append((name, False, spec))
        elif re.match(r"^\d", spec):
            out.append((name, True, spec))
    return out


# ------------------------------------------------------- secrets: history


def is_placeholder(value):
    """قيمة اختبار أو نموذج، مش سر حقيقي."""
    raw = str(value).strip()
    quoted = re.findall(r"[\"']([^\"']{8,})[\"']", raw)
    v = (quoted[-1] if quoted else raw).strip().strip("'\"").lower()
    if not v:
        return True
    if v.startswith("<") or v.endswith(">"):
        return True
    if any(w in v for w in PLACEHOLDER_WORDS):
        return True
    if len(set(v)) <= 3:
        return True
    # نمط متكرر: "0123456789abcdef" مكرر، أو "abcdefabcdef"
    if len(v) >= 16:
        for period in range(4, min(17, len(v) // 2 + 1)):
            if v == (v[:period] * (len(v) // period + 1))[:len(v)]:
                return True
    return False


def mask_secret(value):
    """أول ٦ وآخر ٤ حروف بس، عشان التقرير مايبقاش نسخة من السر."""
    v = str(value).strip()
    if len(v) <= 12:
        return v[:3] + "…"
    return v[:6] + "…" + v[-4:]


def scan_history(git, max_bytes=HISTORY_CAP_BYTES):
    """يفحص كل السطور المضافة في تاريخ المستودع كله (مش آخر كوميت)."""
    out = git("log", "-p", "--all", "--no-merges", "--no-color", "--pretty=format:@@@%H")
    empty = {"available": False, "commits": 0, "secrets": [], "placeholders": 0,
             "bytes": 0, "truncated": False}
    if out is None:
        return empty
    total = len(out)
    truncated = total > max_bytes
    text = out[:max_bytes]
    commits = set()
    secrets, placeholders = [], 0
    seen = set()
    commit = ""
    rel = ""
    lineno = 0
    for raw in text.splitlines():
        if raw.startswith("@@@"):
            commit = raw[3:].strip()
            commits.add(commit)
            continue
        if raw.startswith("+++ b/"):
            rel = raw[6:]
            continue
        if raw.startswith("@@"):
            m = re.search(r"\+(\d+)", raw)
            if m:
                lineno = int(m.group(1)) - 1
            continue
        if raw.startswith("+") and not raw.startswith("+++"):
            lineno += 1
            line = raw[1:]
            if len(line) > 4000:
                continue
            for rule, pattern in SECRET_PATTERNS:
                m = pattern.search(line)
                if not m:
                    continue
                value = m.group(0)
                if is_placeholder(value):
                    placeholders += 1
                    break
                key = (rule, rel, value)
                if key in seen:
                    break
                seen.add(key)
                secrets.append({
                    "rule": rule,
                    "file": rel or "?",
                    "line": lineno,
                    "commit": commit[:12],
                    "sample": mask_secret(value),
                    "test_path": bool(re.search(r"(?i)(^|/)(tests?|specs?|fixtures?|certs?)(/|$)", rel)),
                })
                break
        elif raw.startswith(" "):
            lineno += 1
    return {"available": True, "commits": len(commits), "secrets": secrets,
            "placeholders": placeholders, "bytes": min(total, max_bytes),
            "truncated": truncated}


def read_incidents(root):
    """سجل الحوادث: لكل حادثة لازم يكون فيها سطر إلغاء من الخدمة."""
    path = os.path.join(root, INCIDENT_FILE)
    if not os.path.exists(path):
        return None
    text = read_text(path)
    blocks = [b for b in re.split(r"(?m)^##\s+", text)[1:] if b.strip()]
    incidents = []
    for block in blocks:
        title = block.splitlines()[0].strip()
        rev = re.search(r"(?im)^\s*[-*]\s*أُلغي من الخدمة\s*:\s*(.+)$", block)
        hist = re.search(r"(?im)^\s*[-*]\s*اتشال من التاريخ\s*:\s*(.+)$", block)
        rev_text = rev.group(1).strip() if rev else ""
        revoked = bool(rev_text) and rev_text not in ("لا", "لسه", "-", "—")
        incidents.append({
            "title": title,
            "revoked": revoked,
            "history": hist.group(1).strip() if hist else "",
        })
    return incidents


# ------------------------------------------------------------ fact collector


def collect_facts(root, git=None, history_cap=HISTORY_CAP_BYTES):
    git = git or Git(root)
    facts = {"root": root, "is_git": False}
    if git("rev-parse", "--is-inside-work-tree") is not None:
        facts["is_git"] = True

    remotes = []
    for line in git.lines("remote", "-v") or []:
        parts = line.split()
        if len(parts) >= 2 and (parts[0], parts[1]) not in [(r[0], r[1]) for r in remotes]:
            remotes.append((parts[0], parts[1]))
    facts["remotes"] = remotes
    # المرايا بتيجي من إعداد بيتقرا وقت التشغيل (--mirrors)، مش من ملف في المستودع.
    facts["mirrors"] = []
    facts["mirrors_given"] = False

    facts["commits_total"] = 0
    facts["commits_signed"] = 0
    facts["authors"] = []
    facts["unattributed"] = 0
    if facts["is_git"]:
        sig = git.lines("log", "--format=%G?") or []
        facts["commits_total"] = len(sig)
        facts["commits_signed"] = sum(1 for s in sig if s.strip() in ("G", "U"))
        facts["authors"] = sorted({a for a in (git.lines("log", "--format=%ae") or []) if a.strip()})
        facts["unattributed"] = sum(
            1 for a in (git.lines("log", "--format=%ae") or [])
            if not a.strip() or "unknown" in a.lower() or a.strip() == "-"
        )

    tags = git.lines("tag", "--list") or []
    facts["tags"] = sorted(tags)
    facts["latest_tag"] = ""
    ordered = git.lines("for-each-ref", "--sort=-creatordate", "--format=%(refname:short)", "refs/tags") or []
    if ordered:
        facts["latest_tag"] = ordered[0].strip()
    elif tags:
        facts["latest_tag"] = sorted(tags)[-1]
    signed_tags = 0
    for t in tags[:50]:
        body = git("cat-file", "-p", t) or ""
        if "BEGIN PGP SIGNATURE" in body or "BEGIN SSH SIGNATURE" in body:
            signed_tags += 1
    facts["signed_tags"] = signed_tags

    tracked = git.lines("ls-files") or []
    facts["tracked_files"] = tracked
    facts["tracked_count"] = len(tracked)

    checksum_names = set()
    binaries, unhashed = [], []
    lockfiles, manifests = [], []
    test_files, code_files = [], []
    test_loc = source_loc = py_loc = 0
    ci_text = ""
    workflow_files = []
    codeowners = False
    release_workflow = False

    for full, rel in iter_files(root):
        base = os.path.basename(rel)
        if CHECKSUM_RE.match(base):
            checksum_names |= parse_checksums(read_text(full))
            continue
        if base in LOCKFILE_NAMES:
            lockfiles.append(rel)
            continue
        if REQ_FILE_RE.match(base) or base in ("package.json", "pyproject.toml", "Pipfile", "setup.py"):
            manifests.append(rel)
        if rel.startswith(".github/workflows/") and rel.endswith((".yml", ".yaml")):
            wf_text = read_text(full)
            ci_text += wf_text + "\n"
            workflow_files.append((rel, wf_text))
            if re.search(r"(?i)(tag|release)", read_text(full)):
                release_workflow = True
        if base.upper() == "CODEOWNERS":
            codeowners = True
        ext = os.path.splitext(base)[1].lower()
        if ext in CODE_EXT:
            n = read_text(full).count("\n") + 1
            if TEST_FILE_RE.match(base) or any(p in ("tests", "test", "spec", "__tests__") for p in rel.split("/")[:-1]):
                test_files.append(rel)
                test_loc += n
            else:
                code_files.append(rel)
                source_loc += n
                if ext == ".py":
                    py_loc += n
        if is_binary(full, rel):
            binaries.append(rel)

    for b in binaries:
        if b not in checksum_names and os.path.basename(b) not in {os.path.basename(n) for n in checksum_names}:
            unhashed.append(b)

    facts["lockfiles"] = sorted(lockfiles)
    facts["manifests"] = sorted(manifests)
    facts["test_files"] = sorted(test_files)
    facts["test_loc"] = test_loc
    facts["source_loc"] = source_loc
    facts["py_loc"] = py_loc
    facts["binaries"] = sorted(binaries)
    facts["binaries_unhashed"] = sorted(unhashed)
    facts["checksum_files"] = sorted(checksum_names)
    facts["codeowners"] = codeowners
    facts["release_workflow"] = release_workflow
    facts["ci_text"] = ci_text
    facts["workflow_files"] = workflow_files

    specs = []
    for rel in facts["manifests"]:
        base = os.path.basename(rel)
        text = read_text(os.path.join(root, rel))
        if base == "package.json":
            specs += specs_from_package_json(text)
        elif base == "pyproject.toml":
            specs += specs_from_pyproject(text)
        else:
            specs += specs_from_requirements(text)
    facts["specs"] = specs
    facts["deps_total"] = len(specs)
    facts["deps_exact"] = sum(1 for _, exact, _ in specs if exact)

    build_text = ""
    for name in ("Makefile", "makefile", "GNUmakefile", "tox.ini", "noxfile.py"):
        path = os.path.join(root, name)
        if os.path.exists(path):
            build_text += read_text(path) + "\n"
    facts["ci_runs_tests"] = ci_runs_tests(ci_text, build_text)

    # عائلة الأسرار
    facts["history"] = scan_history(git, max_bytes=history_cap) if facts["is_git"] else {
        "available": False, "commits": 0, "secrets": [], "placeholders": 0,
        "bytes": 0, "truncated": False,
    }
    facts["personal_emails"] = [a for a in facts["authors"] if not NOREPLY_RE.search(a)]
    facts["incidents"] = read_incidents(root)
    return facts


RUNNER_RE = re.compile(
    r"(?i)\b(pytest|py\.test|unittest|tox|nox|npm\s+(run\s+)?test|yarn\s+test|pnpm\s+test"
    r"|go\s+test|cargo\s+test|mvn\s+test|gradle\s+test|rspec|phpunit|dotnet\s+test)\b"
)


def parse_makefile(text):
    """خريطة: هدف → (متطلبات، وصفة)."""
    targets, current = {}, None
    for line in text.splitlines():
        if line.startswith("\t") and current:
            targets[current][1].append(line)
            continue
        m = re.match(r"^([A-Za-z0-9_.%-]+)\s*:(?!=)\s*(.*)$", line)
        if m:
            current = m.group(1)
            prereq = [p for p in m.group(2).split() if not p.startswith("-")]
            targets.setdefault(current, ([], []))[0].extend(prereq)
            continue
        if line.strip() and not line.startswith("#"):
            current = None
    return targets


def _target_runs_tests(targets, target, depth=3, seen=None):
    seen = seen or set()
    if depth < 0 or target in seen or target not in targets:
        return False
    seen.add(target)
    prereqs, recipe = targets[target]
    body = "\n".join(recipe)
    if RUNNER_RE.search(body):
        return True
    for called in re.findall(r"\$\(MAKE\)\s+([A-Za-z0-9_.-]+)", body):
        if _target_runs_tests(targets, called, depth - 1, seen):
            return True
    return any(_target_runs_tests(targets, p, depth - 1, seen) for p in prereqs)


def _makefile_target_runs_tests(build_text, target):
    return _target_runs_tests(parse_makefile(build_text), target)


def ci_runs_tests(ci_text, build_text=""):
    """CI بيشغّل اختبارات؟ بيدوّر على المشغّل مباشرة، أو على هدف make بينده اختبار."""
    if not ci_text:
        return False
    if RUNNER_RE.search(ci_text):
        return True
    for target in set(re.findall(r"(?i)\bmake\s+([a-z0-9_.-]+)", ci_text)):
        if build_text and _makefile_target_runs_tests(build_text, target):
            return True
    return False


# ------------------------------------------------------------------- checks


def metric(name, value, unit, fix, note=""):
    m = {"name": name, "value": value, "unit": unit, "fix": fix}
    if note:
        m["note"] = note
    return m


WITNESS = {
    1: "أسماء المستضيفين وعدد الـremotes، من git remote -v",
    2: "signed_ratio + قائمة المؤلفين + عدد الكوميتات المجهولة",
    3: "ملفات الاختبار + سطر الـCI اللي بيشغّلها + إن الاختبار بيستدعي الوحدة الحقيقية",
    4: "lockfiles + exact_ratio + قائمة الوسوم وآخرها",
    5: "كل ملف ثنائي وأول بصمة ليه في ملف بصمات",
    6: "CODEOWNERS + حماية الفرع من الـAPI + عدد الوسوم الموقعة",
    7: "كل لقب بيتسجل باسم النمط + الكوميت/المسار + رقم السطر + المفتاح مقنّع. القيمة الكاملة ما بتتكتبش في أي مخرج",
    8: "درجة Scorecard لكل فحص من الـAPI + كل uses: مش مثبت على SHA",
    9: "كل لقب باسم الـCWE + المسار ورقم السطر + قائمة الأنماط اللي اتفحصت",
    10: "سطر في AGENT.md لكل فعل + كل أمر عالي الأثر في الكود ومش معلن",
    11: "سطر في RESTORE.log: التاريخ، الوسم، النتيجة، مصدر النسخة، بصمة الشجرة",
}

SOURCE = {
    7: "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html",
    8: "https://github.com/ossf/scorecard/blob/main/docs/checks.md · https://slsa.dev/spec/",
    9: "https://owasp.org/www-project-application-security-verification-standard/ · "
       "https://cwe.mitre.org/top25/archive/2026/2026_cwe_top25.html · "
       "https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html",
    10: "https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/ · "
        "https://openai.com/index/practices-for-governing-agentic-ai-systems/",
    11: "https://www.cisa.gov/sites/default/files/publications/data_backup_options.pdf · "
        "https://csrc.nist.gov/pubs/sp/800/34/r1/upd1/final",
}

def result(rid, key, title, verdict, reason, metrics):
    return {
        "id": rid, "key": key, "title": title, "title_en": TITLES_EN.get(key, ""),
        "verdict": verdict, "reason": reason, "metrics": metrics,
        "witness": WITNESS.get(rid, ""), "source": SOURCE.get(rid, ""),
    }


def check_multiplicity(f):
    remotes = f["remotes"]
    mirror_urls = f.get("mirrors") or []
    remote_hosts = {host_of(u) for _, u in remotes if host_of(u)}
    mirror_hosts = {host_of(u) for u in mirror_urls if host_of(u)}
    hosts = sorted(remote_hosts | mirror_hosts)
    ms = [
        metric("remotes", len(remotes), "عدد", "git remote -v"),
        metric("remote_hosts", len(remote_hosts), "عدد", "git remote add mirror <url>",
               note=", ".join(sorted(remote_hosts)) if remote_hosts else "مفيش"),
        metric("declared_mirrors", len(mirror_urls), "عدد",
               "مرّر --mirrors=<host> وقت التشغيل",
               note=", ".join(sorted(mirror_hosts)) if mirror_hosts else "مفيش"),
    ]
    if not f["is_git"]:
        return result(1, "multiplicity", RULES[0][2], UNKNOWN,
                      "المشروع مش مستودع git، فمفيش نسخ تتقاس", ms)
    if len(hosts) >= 2:
        from_mirrors = sorted(mirror_hosts - remote_hosts)
        extra = (f"؛ المرآة جاية من الإعداد ({'، '.join(from_mirrors)})" if from_mirrors else "")
        return result(1, "multiplicity", RULES[0][2], VERIFIED,
                      f"نسختين على مستضيفين مستقلين ({'، '.join(hosts)}){extra}", ms)
    if not f.get("mirrors_given"):
        return result(1, "multiplicity", RULES[0][2], UNKNOWN,
                      "المستودع شايف مستضيف واحد من الـremotes. لو ليه مرآة على مستضيف تاني، "
                      "مرّرها بالإعداد (--mirrors=<host>) وقت التشغيل؛ من غيرها الأداة مش بتدّعي إن مفيش مرآة", ms)
    return result(1, "multiplicity", RULES[0][2], BROKEN,
                  "المرآة اللي في الإعداد على نفس المستضيف: مش استقلال. "
                  "التعدد المقاس هو استقلال المستضيفين، مش عدد الـremotes على نفس المستضيف", ms)


def check_attribution(f):
    total = f["commits_total"]
    signed = f["commits_signed"]
    ratio = round(100.0 * signed / total, 1) if total else 0.0
    ms = [
        metric("commits", total, "عدد", "git log --oneline | wc -l"),
        metric("commits_signed", signed, "عدد", "git config commit.gpgsign true && git config user.signingkey <KEY>"),
        metric("signed_ratio", ratio, "٪", "git log --show-signature -5"),
        metric("authors", len(f["authors"]), "عدد", "git shortlog -sne"),
        metric("unattributed_commits", f["unattributed"], "عدد", "git log --format='%h %ae'"),
    ]
    if not f["is_git"]:
        return result(2, "attribution", RULES[1][2], UNKNOWN, "مفيش مستودع git: مفيش سلسلة مؤلفين معروفة تتقاس", ms)
    if total == 0:
        return result(2, "attribution", RULES[1][2], UNKNOWN, "المستودع بلا كوميتات", ms)
    if ratio == 100.0 and f["unattributed"] == 0:
        return result(2, "attribution", RULES[1][2], VERIFIED,
                      f"كل {total} كوميت موقّع وبإيميل مؤلف معروف", ms)
    bits = []
    if signed < total:
        bits.append(f"{total - signed} من {total} كوميت بلا توقيع")
    if f["unattributed"]:
        bits.append(f"{f['unattributed']} كوميت بلا مؤلف معروف")
    return result(2, "attribution", RULES[1][2], BROKEN, "، ".join(bits), ms)


def _repo_module_names(root):
    names = set()
    try:
        for entry in os.listdir(root):
            full = os.path.join(root, entry)
            if entry.endswith(".py"):
                names.add(entry[:-3])
            elif os.path.isdir(full) and not entry.startswith(".") and entry not in SKIP_DIRS:
                if os.path.exists(os.path.join(full, "__init__.py")) or entry in ("src", "lib"):
                    names.add(entry)
                    if entry in ("src", "lib"):
                        try:
                            for sub in os.listdir(full):
                                if sub.endswith(".py"):
                                    names.add(sub[:-3])
                                elif os.path.isdir(os.path.join(full, sub)):
                                    names.add(sub)
                        except OSError:
                            pass
    except OSError:
        pass
    names.discard("setup")
    names.discard("conftest")
    return {n for n in names if n}


def tests_call_real_code(f):
    mods = _repo_module_names(f["root"])
    if not mods or not f["test_files"]:
        return False
    for rel in f["test_files"][:200]:
        text = read_text(os.path.join(f["root"], rel))
        for m in re.finditer(r"(?m)^\s*(?:from|import)\s+([A-Za-z0-9_]+)", text):
            if m.group(1) in mods:
                return True
    return False


def check_execution(f):
    real = tests_call_real_code(f)
    ms = [
        metric("test_files", len(f["test_files"]), "عدد", "python3 -m unittest discover -s tests -v"),
        metric("test_lines", f["test_loc"], "سطر", "python3 -m unittest discover -s tests -v"),
        metric("source_lines", f["source_loc"], "سطر", "git ls-files '*.py' | xargs wc -l"),
        metric("ci_runs_tests", 1 if f["ci_runs_tests"] else 0, "0/1", "أضف خطوة تشغيل الاختبارات في .github/workflows"),
        metric("tests_import_repo_code", 1 if real else 0, "0/1", "خلّي الاختبار ينادي الوحدة الحقيقية مش نسخة مزيّفة"),
    ]
    py_share = round(100.0 * f.get("py_loc", 0) / f["source_loc"], 1) if f["source_loc"] else 0.0
    ms.append(metric("python_share_pct", py_share, "٪",
                     "الفحص ده بيقرا بايثون بس؛ لمشروع بلغة تانية محتاج فحص خاص بيها"))
    if f["source_loc"] == 0:
        return result(3, "execution", RULES[2][2], UNKNOWN, "مفيش كود مصدري يتقاس", ms)
    if py_share < 50.0:
        return result(3, "execution", RULES[2][2], UNKNOWN,
                      f"بايثون {py_share}% من الكود المصدري بس، وفحص «الاختبار بيستدعي الكود» مبني على بايثون: "
                      "الحكم مش موثوق لمشروع بالحجم ده من لغة تانية", ms)
    if not f["test_files"]:
        return result(3, "execution", RULES[2][2], BROKEN, "مفيش اختبارات: مفيش تشغيل يتحقق بالكود", ms)
    if not real:
        return result(3, "execution", RULES[2][2], BROKEN,
                      "الاختبارات مش بتستدعي كود المستودع نفسه (بتديله القيم بإيدها)", ms)
    if not f["ci_runs_tests"]:
        return result(3, "execution", RULES[2][2], BROKEN,
                      "فيه اختبارات بس مفيش أتمتة بتشغّلها، فالتشغيل بيد الإنسان", ms)
    return result(3, "execution", RULES[2][2], VERIFIED,
                  f"{len(f['test_files'])} ملف اختبار بتستدعي الكود الحقيقي، وبيتشغلوا في CI", ms)


def check_canonical(f):
    total, exact = f["deps_total"], f["deps_exact"]
    ratio = round(100.0 * exact / total, 1) if total else 0.0
    ms = [
        metric("lockfiles", len(f["lockfiles"]), "عدد",
               "pip freeze > requirements.txt  |  npm install --package-lock-only"),
        metric("dependencies", total, "عدد", "أضف ملف اعتماديات مثبّت"),
        metric("exact_pins", exact, "عدد", "بدّل >= و^ و~ بـ =="),
        metric("exact_ratio", ratio, "٪", "pip-compile --generate-hashes  |  npm ci"),
        metric("tags", len(f["tags"]), "عدد", "git tag -a v1.0.0 -m 'v1.0.0' && git push --tags"),
        metric("latest_tag", f["latest_tag"] or "—", "نص", "git describe --tags --abbrev=0"),
    ]
    if total == 0 and not f["tags"]:
        return result(4, "canonical", RULES[3][2], UNKNOWN,
                      "مفيش اعتماديات ولا وسوم: مفيش نسخة مرجعية تتقاس", ms)
    problems = []
    if total and not f["lockfiles"]:
        problems.append("مفيش lockfile")
    if total and ratio < 100.0:
        problems.append(f"{total - exact} اعتمادية بمدى مش بنسخة")
    if not f["tags"]:
        problems.append("مفيش أي وسم، فمفيش نسخة معتمدة تتوزّع")
    if problems:
        return result(4, "canonical", RULES[3][2], BROKEN, "، ".join(problems), ms)
    bits = []
    if total:
        bits.append(f"نسخ مثبتة 100٪ ({exact}/{total})")
        if f["lockfiles"]:
            bits.append("lockfile")
    else:
        bits.append("مفيش اعتماديات تتثبت")
    bits.append(f"{len(f['tags'])} وسم، آخرها {f['latest_tag']}")
    return result(4, "canonical", RULES[3][2], VERIFIED, "، ".join(bits), ms)


def check_original(f):
    bins, unhashed = f["binaries"], f["binaries_unhashed"]
    ms = [
        metric("binaries", len(bins), "عدد", "git ls-files | xargs file | grep -i binary"),
        metric("binaries_without_hash", len(unhashed), "عدد",
               "sha256sum <file> >> SHA256SUMS"),
        metric("checksum_files", len(f["checksum_files"]), "عدد", "sha256sum -c SHA256SUMS"),
    ]
    if not bins:
        return result(5, "original", RULES[4][2], VERIFIED,
                      "مفيش ملفات ثنائية محفوظة في المستودع، فمفيش ملف بيتغير من غير ما حد يشوف", ms)
    if unhashed:
        sample = "، ".join(unhashed[:3]) + ("…" if len(unhashed) > 3 else "")
        return result(5, "original", RULES[4][2], BROKEN,
                      f"{len(unhashed)} ملف ثنائي من غير بصمة ({sample})", ms)
    return result(5, "original", RULES[4][2], VERIFIED, "كل الثنائيات ليها بصمة في ملف بصمات", ms)


def check_authorization(f, protection=None):
    tags = len(f["tags"])
    signed = f["signed_tags"]
    ms = [
        metric("codeowners", 1 if f["codeowners"] else 0, "0/1", "mkdir -p .github && echo '* @owner' > .github/CODEOWNERS"),
        metric("signed_tags", signed, "عدد", "git tag -s v1.0.0 -m 'v1.0.0'"),
        metric("tags", tags, "عدد", "git tag --list"),
        metric("branch_protection", {True: 1, False: 0}.get(protection, "غير معروف"), "0/1",
               "gh api -X PUT repos/:owner/:repo/branches/main/protection"),
        metric("release_workflow", 1 if f["release_workflow"] else 0, "0/1",
               "أضف .github/workflows/release.yml يشتغل على الوسوم بس"),
    ]
    if protection is None:
        return result(6, "authorization", RULES[5][2], UNKNOWN,
                      "حماية الفرع مش مقروءة من غير API المستضيف؛ شغّل --online أو نفّذ أمر الفحص", ms)
    if not f["codeowners"]:
        return result(6, "authorization", RULES[5][2], BROKEN, "مفيش CODEOWNERS: مفيش مالك معلن للملفات", ms)
    if not protection:
        return result(6, "authorization", RULES[5][2], BROKEN, "الفرع الرئيسي بلا حماية: أي حد بيدفع", ms)
    if tags and signed < tags:
        return result(6, "authorization", RULES[5][2], BROKEN,
                      f"{tags - signed} وسم من {tags} بلا توقيع، فالنشر مش بتفويض موثق", ms)
    return result(6, "authorization", RULES[5][2], VERIFIED,
                  "CODEOWNERS + حماية فرع + كل الوسوم موقعة", ms)


# -------------------------------------------------- account family checks


def check_owner_two_factor(f, online=None):
    value = None if not online else online.get("two_factor")
    shown = "غير معروف" if value is None else int(bool(value))
    ms = [metric(
        "two_factor", shown, "0/1",
        "gh api user --jq .two_factor_authentication  |  Settings ← Password and authentication ← Enable 2FA")]
    if value is None:
        return result(1, "owner_two_factor", ACCOUNT_RULES[0][2], UNKNOWN,
                      "حالة العاملين على الحساب مش مقروءة من غير API المستضيف: شغّل --online بـGITHUB_TOKEN أو نفّذ الأمر بنفسك", ms)
    if value:
        return result(1, "owner_two_factor", ACCOUNT_RULES[0][2], VERIFIED,
                      "الحساب اللي شايل النسخة عليه عامل تاني (2FA)", ms)
    return result(1, "owner_two_factor", ACCOUNT_RULES[0][2], BROKEN,
                  "الحساب بلا عامل تاني: باسورد واحد هو الحماية الوحيدة لكل النسخ اللي عليه", ms)


def check_push_accounts_two_factor(f, online=None):
    push = (online or {}).get("push_accounts")
    org2fa = (online or {}).get("org_requires_two_factor")
    owner2fa = (online or {}).get("two_factor")
    ms = [
        metric("push_accounts", len(push) if push is not None else "غير معروف", "عدد",
               "gh api repos/:owner/:repo/collaborators?affiliation=direct --jq '.[].login'"),
        metric("org_requires_two_factor", "غير معروف" if org2fa is None else int(bool(org2fa)), "0/1",
               "gh api orgs/:org --jq .two_factor_requirement_enabled"),
        metric("owner_two_factor", "غير معروف" if owner2fa is None else int(bool(owner2fa)), "0/1",
               "gh api user --jq .two_factor_authentication"),
    ]
    if not online or push is None:
        return result(2, "push_accounts_two_factor", ACCOUNT_RULES[1][2], UNKNOWN,
                      "قائمة الحسابات اللي بتدفع وحالة العاملين بتاعتها مش مقروءة من غير API المستضيف: شغّل --online", ms)
    if org2fa:
        return result(2, "push_accounts_two_factor", ACCOUNT_RULES[1][2], VERIFIED,
                      "الأورجانيزيشن بيفرض العاملين على كل أعضائه، فأي حساب بيدفع مغطّى", ms)
    if owner2fa is None:
        return result(2, "push_accounts_two_factor", ACCOUNT_RULES[1][2], UNKNOWN,
                      "الحساب المالك هو اللي بيقدر يدفع، لكن حالة العاملين عليه مش مقروءة بالتوكن ده "
                      "(محتاجة صلاحية read:user): نفّذ gh api user --jq .two_factor_authentication بنفسك", ms)
    if not owner2fa:
        return result(2, "push_accounts_two_factor", ACCOUNT_RULES[1][2], BROKEN,
                      "الحساب المالك بلا عامل تاني، وهو نفسه بيقدر يدفع", ms)
    if len(push) <= 1:
        return result(2, "push_accounts_two_factor", ACCOUNT_RULES[1][2], VERIFIED,
                      "حساب واحد بس بيقدر يدفع، وعليه عاملين", ms)
    return result(2, "push_accounts_two_factor", ACCOUNT_RULES[1][2], UNKNOWN,
                  f"{len(push)} حسابات بتقدر تدفع، وجيت هب مابيوضحش حالة العاملين عندهم "
                  "إلا لو الأورجانيزيشن بيفرضها: إما فرض العاملين على الأورجانيزيشن أو مراجعة كل حساب بإيدك", ms)


# -------------------------------------------------- secrets family checks


def check_no_secret_in_history(f):
    h = f.get("history") or {}
    secrets = h.get("secrets") or []
    # القاعدة ٧ من برانش rules-7-11 ("صفر أسرار في التاريخ") اتنقلت هنا:
    # مسح الشغل الحالي كمان، وملف allowlist واحد للتاريخ والشغل، وسقف المسح.
    tree_hits, tree_files, tree_placeholders = scan_tree(f["root"]) if f.get("root") else ([], 0, 0)
    allow = load_secret_allowlist(f["root"]) if f.get("root") else []
    tree_hits, tree_allowed = excuse(tree_hits, allow)

    def allowed_in_history(s):
        return any(name == s.get("rule") and (not where or where in s.get("file", ""))
                   for name, where in allow)

    secrets = [s for s in secrets if not allowed_in_history(s)]
    ms = [
        metric("secrets_found", len(secrets), "عدد",
               "ألغِ المفتاح من الخدمة الأول، وبعدها git filter-repo --invert-paths --path <الملف>"),
        metric("commits_scanned", h.get("commits", 0), "عدد", "git log -p --all --no-color"),
        metric("secrets_in_test_paths", sum(1 for s in secrets if s.get("test_path")), "عدد",
               "مفتاح تحت tests/ أو certs/ بيتحسب سر برضه: الأداة مابتفرّقش مفتاح اختبار عن مفتاح شغل"),
        metric("placeholders_ignored", h.get("placeholders", 0), "عدد",
               "قيم متسلسلة أو فيها example/dummy: بتتحسب نموذج مش سر"),
        metric("history_truncated", 1 if h.get("truncated") else 0, "0/1",
               "ارفع السقف: python3 measure.py <path> --history-cap 200000000"),
        metric("secrets_in_worktree", len(tree_hits), "عدد",
               "شيل المفتاح من الملف الحالي، وحطه في متغير بيئة أو في الخزنة"),
        metric("secrets_allowlisted", tree_allowed, "عدد",
               f"راجع {SECRET_ALLOW_FILE}: كل استثناء مكتوب بالاسم والمسار"),
        metric("worktree_files_scanned", tree_files, "عدد", "git ls-files | wc -l"),
        metric("worktree_placeholders_ignored", tree_placeholders, "عدد",
               "قيم متسلسلة أو فيها example/dummy في الشغل الحالي: نموذج مش سر"),
    ]
    if not f.get("is_git"):
        return result(1, "no_secret_in_history", SECRET_RULES[0][2], UNKNOWN,
                      "المشروع مش مستودع git: مفيش تاريخ يتفحص", ms)
    if not h.get("available"):
        return result(1, "no_secret_in_history", SECRET_RULES[0][2], UNKNOWN,
                      "التاريخ مقروش (git log -p فشل أو عدّى الوقت المسموح)", ms)
    if h.get("truncated"):
        return result(1, "no_secret_in_history", SECRET_RULES[0][2], UNKNOWN,
                      f"التاريخ أكبر من سقف الفحص ({h.get('bytes', 0)} بايت مقروءة)، فالحكم ناقص", ms)
    if tree_hits:
        sample = "، ".join(f"{h['pattern']} في {h['where']} ({h['masked']})" for h in tree_hits[:3])
        return result(1, "no_secret_in_history", SECRET_RULES[0][2], BROKEN,
                      f"{len(tree_hits)} سر في الشغل الحالي: {sample}", ms)
    if secrets:
        sample = "، ".join(f"{s['file']}@{s['commit']} ({s['rule']})" for s in secrets[:3])
        more = "…" if len(secrets) > 3 else ""
        in_tests = sum(1 for s in secrets if s.get("test_path"))
        where = f" ({in_tests} منهم تحت مسارات اختبار أو شهادات)" if in_tests else ""
        return result(1, "no_secret_in_history", SECRET_RULES[0][2], BROKEN,
                      f"{len(secrets)} سر في التاريخ{where}: {sample}{more}", ms)
    skipped = h.get("placeholders", 0)
    tail = f"و{skipped} قيمة نموذج اتخطت" if skipped else "ومفيش قيم نموذج"
    return result(1, "no_secret_in_history", SECRET_RULES[0][2], VERIFIED,
                  f"صفر سر في {h.get('commits', 0)} كوميت، {tail}", ms)


def check_no_personal_email_in_public(f, online=None):
    personal = f.get("personal_emails") or []
    private = None if not online else online.get("private")
    visibility = "غير معروف" if private is None else ("خاص" if private else "علني")
    ms = [
        metric("author_emails", len(f.get("authors") or []), "عدد", "git log --format=%ae | sort -u"),
        metric("personal_author_emails", len(personal), "عدد",
               "git config user.email \"<id>+<user>@users.noreply.github.com\""),
        metric("repo_visibility", visibility, "نص", "gh api repos/:owner/:repo --jq .private"),
    ]
    if not f.get("is_git"):
        return result(2, "no_personal_email_in_public", SECRET_RULES[1][2], UNKNOWN,
                      "مفيش مستودع git: مفيش مؤلفين يتقاسوا", ms)
    if private is None:
        return result(2, "no_personal_email_in_public", SECRET_RULES[1][2], UNKNOWN,
                      "ظهور المستودع (علني/خاص) مش مقروء من غير API المستضيف: شغّل --online", ms)
    if private:
        return result(2, "no_personal_email_in_public", SECRET_RULES[1][2], VERIFIED,
                      "المستودع خاص، فالإيميل مش ظاهر للناس (القاعدة مطلوبة نظرياً ومش محتاجة فعل)", ms)
    if personal:
        sample = "، ".join(personal[:3]) + ("…" if len(personal) > 3 else "")
        return result(2, "no_personal_email_in_public", SECRET_RULES[1][2], BROKEN,
                      f"{len(personal)} إيميل شخصي كمؤلف في مستودع علني: {sample}", ms)
    return result(2, "no_personal_email_in_public", SECRET_RULES[1][2], VERIFIED,
                  "كل مؤلفي المستودع العلني بإيميل noreply أو إيميل مستعار", ms)


def check_revoke_before_rewrite(f):
    incidents = f.get("incidents")
    if incidents is None:
        ms = [
            metric("incidents", 0, "عدد",
                   f"أنشئ {INCIDENT_FILE} وفيه سطر «- أُلغي من الخدمة: <تاريخ>» لكل حادثة"),
            metric("incidents_without_revocation", "غير معروف", "عدد", "لا ينطبق قبل وجود السجل"),
        ]
        return result(3, "revoke_before_rewrite", SECRET_RULES[2][2], UNKNOWN,
                      f"مفيش سجل حوادث ({INCIDENT_FILE})، فمفيش دليل إن السر بيتلغي قبل إزالة التاريخ", ms)
    bad = [i for i in incidents if not i["revoked"]]
    ms = [
        metric("incidents", len(incidents), "عدد", f"افتح {INCIDENT_FILE}"),
        metric("incidents_without_revocation", len(bad), "عدد",
               "أضف «- أُلغي من الخدمة: <تاريخ>» لكل حادثة قبل سطر إزالة التاريخ"),
    ]
    if bad:
        sample = "، ".join(i["title"] for i in bad[:3])
        return result(3, "revoke_before_rewrite", SECRET_RULES[2][2], BROKEN,
                      f"{len(bad)} حادثة من {len(incidents)} بلا إلغاء مسجّل: {sample}", ms)
    return result(3, "revoke_before_rewrite", SECRET_RULES[2][2], VERIFIED,
                  f"كل {len(incidents)} حادثة مسجّلة فيها إلغاء من الخدمة", ms)


# ------------------------------------------------------------ online (GitHub)


def repo_slug(f):
    for name, url in f["remotes"]:
        if name != "origin":
            continue
        m = re.search(r"github\.com[:/]+([^/]+)/([^/]+?)(?:\.git)?$", url)
        if m:
            return m.group(1), m.group(2)
    return None


def fetch_branch_protection(f, token, timeout=20):
    slug = repo_slug(f)
    if not slug or not token:
        return None
    import urllib.error
    import urllib.request

    owner, repo = slug
    api = f"https://api.github.com/repos/{owner}/{repo}"
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
               "User-Agent": "measure.py"}

    def get(url):
        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    try:
        default = get(api).get("default_branch") or "main"
    except Exception:
        return None
    try:
        data = get(f"{api}/branches/{default}/protection")
        return bool(data.get("required_status_checks") is not None or data.get("enforce_admins") is not None
                    or data.get("required_pull_request_reviews") is not None)
    except urllib.error.HTTPError as exc:
        return False if exc.code == 404 else None
    except Exception:
        return None


# ------------------------------------------------------------------ measure

# ------------------------------------------------------------------ measure


def _gh_get(url, token, timeout=20):
    import urllib.request
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
               "User-Agent": "measure.py"}
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def fetch_online_facts(f, token, timeout=20):
    """الوقائع اللي مش موجودة في المستودع: العاملين، ظهور المستودع، الحسابات اللي بتدفع."""
    import urllib.error

    if not token:
        return None
    facts = {"two_factor": None, "private": None, "push_accounts": None,
             "org_requires_two_factor": None, "branch_protection": None}
    try:
        facts["two_factor"] = _gh_get("https://api.github.com/user", token, timeout).get(
            "two_factor_authentication")
    except Exception:
        pass

    slug = repo_slug(f)
    if not slug:
        return facts
    owner, repo = slug
    api = f"https://api.github.com/repos/{owner}/{repo}"
    default = "main"
    try:
        meta = _gh_get(api, token, timeout)
        facts["private"] = meta.get("private")
        default = meta.get("default_branch") or "main"
    except Exception:
        pass
    try:
        collab = _gh_get(f"{api}/collaborators?affiliation=direct&per_page=100", token, timeout)
        push = []
        for c in (collab if isinstance(collab, list) else []):
            perms = c.get("permissions") or {}
            if perms.get("push") or perms.get("admin") or perms.get("maintain"):
                push.append(c.get("login"))
        facts["push_accounts"] = push
    except Exception:
        pass
    try:
        org = _gh_get(f"https://api.github.com/orgs/{owner}", token, timeout)
        facts["org_requires_two_factor"] = org.get("two_factor_requirement_enabled")
    except Exception:
        facts["org_requires_two_factor"] = None
    try:
        data = _gh_get(f"{api}/branches/{default}/protection", token, timeout)
        facts["branch_protection"] = bool(
            data.get("required_status_checks") is not None
            or data.get("enforce_admins") is not None
            or data.get("required_pull_request_reviews") is not None)
    except urllib.error.HTTPError as exc:
        facts["branch_protection"] = False if exc.code == 404 else None
    except Exception:
        facts["branch_protection"] = None
    return facts


def _counts(results):
    c = {VERIFIED: 0, BROKEN: 0, UNKNOWN: 0}
    for r in results:
        c[r["verdict"]] += 1
    return c



# ---- قواعد ٨–١١: الدوال (من برانش rules-7-11) ----

def mask(value):
    """مقتطع مقنّع: أول ٤ حروف وطول القيمة. القيمة الكاملة ما تتكتبش في أي مخرج."""
    v = value.strip()
    if len(v) <= 8:
        return "*" * len(v)
    return v[:4] + "…" + f"({len(v)})"


def secret_hits(text, where, lineno=None):
    hits = []
    for name, rx in SECRET_PATTERNS:
        for m in rx.finditer(text):
            hits.append({
                "pattern": name,
                "where": where if lineno is None else f"{where}:{lineno}",
                "masked": mask(m.group(0)),
                "raw": m.group(0),
            })
    return hits


def load_allowlist(root, filename):
    """كل سطر: اسم-النمط  أو  اسم-النمط:جزء-من-المسار. # = تعليق."""
    rules = []
    path = os.path.join(root, filename)
    if not os.path.exists(path):
        return rules
    for line in read_text(path).splitlines():
        s = line.split("#")[0].strip()
        if not s:
            continue
        name, _, where = s.partition(":")
        rules.append((name.strip(), where.strip()))
    return rules


def load_secret_allowlist(root):
    return load_allowlist(root, SECRET_ALLOW_FILE)


def excuse(hits, allow):
    """بيقسم اللقبات: اللي مسموح بيه بالاسم والمسار، واللي لسه واقف."""
    def allowed(hit):
        name = hit.get("pattern") or hit.get("cwe")
        return any(rule == name and (not where or where in hit["where"]) for rule, where in allow)
    return [h for h in hits if not allowed(h)], sum(1 for h in hits if allowed(h))


def scan_tree(root):
    """نفس فحص تاريخ git، بس على الملفات اللي في الشغل دلوقتي.

    القيم النموذجية بتتخطى هنا زي ما بتتخطى في التاريخ، عشان الأداة ما تتناقضش مع نفسها.
    """
    findings, files, placeholders = [], 0, 0
    for full, rel in iter_files(root):
        text = read_text(full)
        if not text:
            continue
        files += 1
        for i, line in enumerate(text.splitlines(), 1):
            for hit in secret_hits(line, rel, i):
                if is_placeholder(hit["raw"]):
                    placeholders += 1
                    continue
                findings.append(hit)
    return findings, files, placeholders


def collect_supply_chain(facts):
    unpinned = []
    for rel, text in facts.get("workflow_files", []):
        for m in USES_RE.finditer(text):
            ref = m.group(1).strip().strip("\"'")
            if not SHA_RE.search(ref):
                unpinned.append({"where": rel, "uses": ref})
    return {"workflows": len(facts.get("workflow_files", [])), "unpinned": unpinned}


def fetch_scorecard(f, timeout=20):
    """درجة Scorecard من الـAPI العام. محتاجة شبكة، عشان كده ما بتتنادىش غير مع --online."""
    slug = repo_slug(f)
    if not slug:
        return None
    import urllib.request

    owner, repo = slug
    url = f"https://api.securityscorecards.dev/projects/github.com/{owner}/{repo}"
    try:
        req = urllib.request.Request(url, headers={"Accept": "application/json",
                                                  "User-Agent": "measure.py"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except Exception:
        return None
    checks = {c.get("name"): c.get("score") for c in data.get("checks", []) if isinstance(c, dict)}
    return {"score": data.get("score"), "checks": checks}


def check_supply_chain(f, scorecard=None):
    d = collect_supply_chain(f)
    sc = scorecard or {}
    checks = sc.get("checks") or {}
    score = sc.get("score")
    pinned = checks.get("Pinned-Dependencies")
    protection = checks.get("Branch-Protection")
    ms = [
        metric("workflows", d["workflows"], "عدد", "ls .github/workflows"),
        metric("unpinned_actions", len(d["unpinned"]), "عدد",
               "ثبّت كل uses: على SHA كامل: uses: owner/action@<40-hex> # vX"),
        metric("scorecard_score", score if score is not None else "غير معروف", "/١٠",
               "https://api.securityscorecards.dev/projects/github.com/<owner>/<repo>"),
        metric("scorecard_pinned_dependencies", pinned if pinned is not None else "غير معروف", "/١٠",
               "شغّل --online أو نفّذ scorecard --local . --checks Pinned-Dependencies"),
        metric("scorecard_branch_protection", protection if protection is not None else "غير معروف", "/١٠",
               "شغّل --online أو نفّذ scorecard --local . --checks Branch-Protection"),
    ]
    if d["unpinned"]:
        sample = "، ".join(f"{u['uses']}" for u in d["unpinned"][:3])
        return result(8, "supply_chain", RULE_TITLES["supply_chain"], BROKEN,
                      f"{len(d['unpinned'])} uses: مش مثبت على SHA ({sample})", ms)
    if score is None:
        # The local fact is enough to judge: every uses: names a commit. The scorecard score is a
        # number shown when --online reads it, not a condition on the rule.
        return result(8, "supply_chain", RULE_TITLES["supply_chain"], VERIFIED,
                      "كل uses: مثبت على SHA كامل؛ ودرجة Scorecard رقم اختياري بيتقرأ بـ--online", ms)
    problems = []
    if score < 7:
        problems.append(f"الدرجة {score} أقل من ٧")
    if pinned is not None and pinned < 10:
        problems.append(f"Pinned-Dependencies {pinned}/10")
    if protection is not None and protection < 10:
        problems.append(f"Branch-Protection {protection}/10")
    if problems:
        return result(8, "supply_chain", RULE_TITLES["supply_chain"], BROKEN, "، ".join(problems), ms)
    return result(8, "supply_chain", RULE_TITLES["supply_chain"], VERIFIED,
                  f"Scorecard {score}/10، والتثبيت وحماية الفرع ١٠/١٠", ms)


def collect_asvs(facts):
    sinks, logged, scanned = [], [], 0
    for full, rel in iter_files(facts["root"]):
        if os.path.splitext(rel)[1].lower() not in CODE_EXT:
            continue
        text = read_text(full)
        if not text:
            continue
        scanned += 1
        for i, line in enumerate(text.splitlines(), 1):
            for name, rx in CWE_SINKS:
                if rx.search(line):
                    sinks.append({"cwe": name, "where": f"{rel}:{i}"})
            if LOG_SECRET_RE.search(line):
                logged.append({"cwe": "CWE-532 secret-in-log", "where": f"{rel}:{i}"})
    missing_permissions = []
    for rel, text in facts.get("workflow_files", []):
        top = re.search(r"(?m)^permissions:\s*(\S*)", text)
        if not top or top.group(1).strip() in ("write-all",):
            missing_permissions.append(rel)
    allow = load_allowlist(facts["root"], CWE_ALLOW_FILE)
    sinks, sinks_allowed = excuse(sinks, allow)
    logged, logged_allowed = excuse(logged, allow)
    return {"sinks": sinks, "logged": logged, "files": scanned,
            "missing_permissions": missing_permissions,
            "allowed": sinks_allowed + logged_allowed}


def check_asvs(f):
    d = collect_asvs(f)
    ms = [
        metric("injection_sinks", len(d["sinks"]), "عدد",
               "شيل shell=True وeval/exec وpickle، وابنِ SQL بباراميترز مش f-string"),
        metric("workflows_without_permissions", len(d["missing_permissions"]), "عدد",
               "حط permissions: contents: read في أول كل workflow (أقل امتياز)"),
        metric("secret_logging_hits", len(d["logged"]), "عدد",
               "امسح كلمة السر/التوكن من أي سطر طباعة أو لوج (CWE-532)"),
        metric("cwe_patterns_checked", len(CWE_SINKS), "عدد",
               "زوّد الأنماط اللي بتفحصها القائمة في measure.py"),
        metric("cwe_allowlisted", d["allowed"], "عدد",
               f"راجع {CWE_ALLOW_FILE}: كل استثناء مكتوب بالاسم والمسار"),
        metric("source_files_scanned", d["files"], "عدد", "git ls-files | wc -l"),
    ]
    if d["sinks"] or d["missing_permissions"] or d["logged"]:
        bits = []
        if d["sinks"]:
            bits.append("مداخل خطرة: " + "، ".join(f"{s['cwe']} في {s['where']}" for s in d["sinks"][:3]))
        if d["missing_permissions"]:
            bits.append("workflows بلا permissions: " + "، ".join(d["missing_permissions"][:3]))
        if d["logged"]:
            bits.append("سر بيتكتب في لوج: " + "، ".join(x["where"] for x in d["logged"][:3]))
        return result(9, "asvs_pack", RULE_TITLES["asvs_pack"], BROKEN, " · ".join(bits), ms)
    if d["files"] == 0:
        return result(9, "asvs_pack", RULE_TITLES["asvs_pack"], UNKNOWN, "مفيش كود مصدري يتفحص", ms)
    return result(9, "asvs_pack", RULE_TITLES["asvs_pack"], VERIFIED,
                  f"{d['files']} ملف اتفحص على {len(CWE_SINKS)} نمط: صفر لقب، وكل workflow معلن صلاحيته", ms)


def parse_agent_policy(root):
    """جدول AGENT.md: | الفعل | أثر عالي | موافقة | سجل |"""
    path = os.path.join(root, AGENT_POLICY_FILE)
    if not os.path.exists(path):
        return None
    rows = []
    for line in read_text(path).splitlines():
        s = line.strip()
        if not s.startswith("|"):
            continue
        cells = [c.strip() for c in s.strip("|").split("|")]
        if len(cells) < 4:
            continue
        if cells[0] == "الفعل" or set(cells[0]) <= set("-: "):
            continue
        rows.append({"action": cells[0], "high_impact": cells[1],
                     "approval": cells[2], "log": cells[3]})
    return rows


def collect_agent(facts):
    rows = parse_agent_policy(facts["root"])
    policy_text = read_text(os.path.join(facts["root"], AGENT_POLICY_FILE))
    high = [r for r in (rows or []) if r["high_impact"].strip() in ("نعم", "yes", "true", "1")]
    no_approval = [r for r in high
                   if not any(k in r["approval"] for k in ("مطلوبة", "required", "always"))]
    no_log = [r for r in high if r["log"].strip() in ("", "-", "—", "لا", "none")]
    ungated = []
    for full, rel in iter_files(facts["root"]):
        ext = os.path.splitext(rel)[1].lower()
        if ext not in CODE_EXT and ext not in (".yml", ".yaml"):
            continue
        text = read_text(full)
        if not text:
            continue
        for name, rx in HIGH_IMPACT_PATTERNS:
            for m in rx.finditer(text):
                matched = m.group(0).strip()
                if rows and matched in policy_text:
                    continue
                ungated.append({"action": name, "where": rel, "matched": matched})
    return {"declared": rows, "high": high, "no_approval": no_approval,
            "no_log": no_log, "ungated": ungated}


def check_agent(f):
    d = collect_agent(f)
    ms = [
        metric("agent_actions_declared", len(d["declared"] or []), "عدد",
               f"اكتب جدول في {AGENT_POLICY_FILE}: | الفعل | أثر عالي | موافقة | سجل |"),
        metric("high_impact_actions", len(d["high"]), "عدد",
               f"علّم الأفعال عالية الأثر بـ نعم في {AGENT_POLICY_FILE}"),
        metric("high_impact_without_approval", len(d["no_approval"]), "عدد",
               "كل فعل عالي الأثر لازم موافقة مطلوبة، مش موافقة اختيارية"),
        metric("high_impact_without_log", len(d["no_log"]), "عدد",
               "كل فعل عالي الأثر لازم سجل: مسار ملف أو سطر في سجل المنصة"),
        metric("ungated_high_impact", len(d["ungated"]), "عدد",
               f"كل أمر عالي الأثر في الكود يتسجل في {AGENT_POLICY_FILE} أو يتشال"),
    ]
    if d["ungated"]:
        sample = "، ".join(f"{u['action']} في {u['where']}" for u in d["ungated"][:3])
        return result(10, "agent", RULE_TITLES["agent"], BROKEN,
                      f"{len(d['ungated'])} فعل عالي الأثر في الكود ومش معلن: {sample}", ms)
    if d["no_approval"] or d["no_log"]:
        bits = []
        if d["no_approval"]:
            bits.append("بلا موافقة: " + "، ".join(r["action"] for r in d["no_approval"][:3]))
        if d["no_log"]:
            bits.append("بلا سجل: " + "، ".join(r["action"] for r in d["no_log"][:3]))
        return result(10, "agent", RULE_TITLES["agent"], BROKEN, " · ".join(bits), ms)
    if not d["declared"]:
        return result(10, "agent", RULE_TITLES["agent"], UNKNOWN,
                      f"مفيش {AGENT_POLICY_FILE} ومفيش أمر عالي الأثر في الكود: مفيش سطح وكيل يتقاس", ms)
    return result(10, "agent", RULE_TITLES["agent"], VERIFIED,
                  f"{len(d['declared'])} فعل معلن، منهم {len(d['high'])} عالي الأثر، كلهم بموافقة وسجل", ms)


def parse_ts(value):
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def collect_restore(facts):
    path = os.path.join(facts["root"], RESTORE_LOG_FILE)
    entries = []
    for line in read_text(path).splitlines():
        s = line.strip()
        if not s.startswith("{"):
            continue
        try:
            entry = json.loads(s)
        except ValueError:
            continue
        if isinstance(entry, dict) and entry.get("ts"):
            entries.append(entry)
    return entries


def check_restore(f):
    entries = collect_restore(f)
    last = entries[-1] if entries else None
    age = None
    if last:
        dt = parse_ts(last.get("ts"))
        if dt:
            age = int((datetime.now(timezone.utc) - dt).total_seconds() // 86400)
    offsite = 0
    if last and last.get("source"):
        source_host = host_of(last["source"])
        origin_hosts = {host_of(u) for n, u in f["remotes"] if n == "origin"}
        offsite = 1 if source_host and source_host not in origin_hosts else 0
    ms = [
        metric("restore_log_entries", len(entries), "عدد", "python3 measure.py . --restore-test"),
        metric("last_restore_age_days", age if age is not None else "غير معروف", "يوم",
               "python3 measure.py . --restore-test"),
        metric("last_restore_result", (last or {}).get("result", "غير معروف"), "نص",
               "python3 measure.py . --restore-test"),
        metric("offsite_restore", offsite, "0/1",
               "خد النسخة من مستضيف تاني (rule 1) واسترجع منها"),
    ]
    if not entries:
        return result(11, "restore", RULE_TITLES["restore"], UNKNOWN,
                      f"مفيش {RESTORE_LOG_FILE}: الاسترجاع ما اتجربش ولا مرة", ms)
    if last.get("result") != "pass":
        return result(11, "restore", RULE_TITLES["restore"], BROKEN,
                      f"آخر استرجاع فشل ({last.get('ref', '؟')})", ms)
    if age is None:
        return result(11, "restore", RULE_TITLES["restore"], UNKNOWN, "تاريخ آخر استرجاع مش مقروء", ms)
    if age > RESTORE_MAX_AGE_DAYS:
        return result(11, "restore", RULE_TITLES["restore"], BROKEN,
                      f"آخر استرجاع ناجح عمره {age} يوم (الحد {RESTORE_MAX_AGE_DAYS})", ms)
    if not offsite:
        return result(11, "restore", RULE_TITLES["restore"], BROKEN,
                      "الاسترجاع اتعمل من نفس المستضيف: مفيش نسخة بره الموقع (rule 1)", ms)
    return result(11, "restore", RULE_TITLES["restore"], VERIFIED,
                  f"استرجاع ناجح من مستضيف تاني عمره {age} يوم", ms)


def run_restore_test(root, git=None):
    """استرجاع حقيقي: تنسخ آخر وسم من الـremote وتقارن بصمة الشجرة. بيسجل سطر في RESTORE.log."""
    facts = collect_facts(root, git=git)
    slug = repo_slug(facts)
    if not slug:
        sys.stderr.write("مفيش origin على GitHub: الاسترجاع محتاج عنوان remote\n")
        return 2
    tag = facts["latest_tag"]
    if not tag:
        sys.stderr.write("مفيش وسم: الاسترجاع بيتعمل على آخر وسم منشور\n")
        return 2
    url = next((u for n, u in facts["remotes"] if n == "origin"), "")
    local = (facts["_git"]("rev-parse", f"{tag}^{{tree}}") or "").strip()
    if not local:
        sys.stderr.write(f"مش قادر أقرا شجرة الوسم {tag} محلياً\n")
        return 2
    tmp = tempfile.mkdtemp(prefix="measure-restore-")
    result_value = "fail"
    try:
        clone = subprocess.run(
            ["git", "clone", "--quiet", "--depth", "1", "--branch", tag, url, tmp],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, encoding="utf-8", errors="replace",
        )
        if clone.returncode == 0:
            remote = subprocess.run(
                ["git", "-C", tmp, "rev-parse", "HEAD^{tree}"],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, encoding="utf-8", errors="replace",
            )
            if remote.returncode == 0 and remote.stdout.strip() == local:
                result_value = "pass"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    entry = {
        "ts": datetime.now().astimezone().isoformat(timespec="seconds"),
        "ref": tag,
        "result": result_value,
        "source": url,
        "tree": local,
    }
    with open(os.path.join(root, RESTORE_LOG_FILE), "a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, ensure_ascii=False, sort_keys=True) + "\n")
    print(f"استرجاع {tag} من {url}: {result_value}")
    print(f"بصمة الشجرة: {local}")
    print(f"اتسجل في {RESTORE_LOG_FILE}")
    return 0 if result_value == "pass" else 1



# ------------------------------------------------------- the ledger family
# One rule in three parts: the record, the witness, and the guarantee.
# Kept in the same tool so that a number here means the same thing as a number there.

LEDGER_ID = 7
LEDGER_KEY = "ledger"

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
CHECKSUM_RUN_RE = re.compile(
    r"(?i)(sha256sum\s+(-c|--check)|shasum\s+-a\s*256\s+-c|Get-FileHash|b3sum\s+-c)"
)
DATE_RE = re.compile(r"\b(20\d\d[-/]\d{1,2}[-/]\d{1,2}|\d{1,2}[-/]\d{1,2}[-/]20\d\d)\b")
BAD_SUBJECTS = {
    "update", "updates", "fix", "fixes", "wip", "test", "tmp", "temp",
    "changes", "change", "edit", "edits", "commit", ".", "-", "",
}


def parse_checksum_pairs(text):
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


def collect_ledger_facts(root, git=None):
    """الحقائق اللي القاعدة دي محتاجاها، مقروءة من المستودع نفسه."""
    git = git or Git(root)
    out = {"root": root, "is_git": False}
    if git("rev-parse", "--is-inside-work-tree") is not None:
        out["is_git"] = True
    out.update({"commits_total": 0, "roots": 0, "shallow": False, "subjects": [], "unrecorded": 0})
    if out["is_git"]:
        out["shallow"] = (git("rev-parse", "--is-shallow-repository") or "").strip() == "true"
        parents = git.lines("rev-list", "--parents", "HEAD") or []
        out["commits_total"] = len(parents)
        out["roots"] = sum(1 for line in parents if len(line.split()) == 1)
        out["subjects"] = git.lines("log", "--format=%s") or []
        out["unrecorded"] = len(git.lines("status", "--porcelain") or [])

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

    out["files"] = files
    out["file_count"] = len(files)
    out["binaries"] = sorted(binaries)
    out["checksum_files"] = sorted(checksum_files)
    out["registers"] = sorted(registers)
    out["reviews"] = sorted(reviews)
    out["ci_text"] = ci_text
    out["verifier_text"] = verifier_text

    entries, mismatched, missing = [], [], []
    for rel in checksum_files:
        for name, digest in parse_checksum_pairs(read_text(os.path.join(root, rel))):
            entries.append((rel, name, digest))
            path = os.path.join(root, name)
            if not os.path.isfile(path):
                missing.append(name)
                continue
            actual = hash_file(path, algo_of(digest))
            if actual is not None and actual != digest:
                mismatched.append(name)
    out["checksum_entries"] = len(entries)
    out["checksums_mismatched"] = sorted(set(mismatched))
    out["checksums_missing"] = sorted(set(missing))
    covered = {n for _, n, _ in entries}
    out["binaries_unhashed"] = sorted(
        b for b in binaries if b not in covered and os.path.basename(b) not in covered
    )

    register_text = "\n".join(read_text(os.path.join(root, r)) for r in registers)
    ledger_files = set(registers) | set(checksum_files)
    covered_total = [rel for rel in files if rel not in ledger_files]
    out["register_listed"] = sum(
        1 for rel in covered_total if rel in register_text or os.path.basename(rel) in register_text
    )
    out["register_total"] = len(covered_total)

    out["ci_present"] = bool(ci_text.strip())
    out["ci_on_change"] = bool(
        re.search(r"(?i)\b(push|pull_request|pull-request|merge_request|branches)\b", ci_text)
    )
    out["ci_checks_hashes"] = bool(CHECKSUM_RUN_RE.search(ci_text))
    names = "\n".join(os.path.basename(f) for f in files)
    out["verifier_present"] = bool(
        VERIFIER_NAMES.search(names)
        or RUNNER_RE.search(verifier_text)
        or CHECKSUM_RUN_RE.search(verifier_text)
        or RUNNER_RE.search(ci_text)
        or CHECKSUM_RUN_RE.search(ci_text)
    )
    out["review_records"] = sum(1 for r in reviews if DATE_RE.search(read_text(os.path.join(root, r))))
    out["review_dated"] = out["review_records"] > 0
    return out


def good_subject(subject):
    s = subject.strip()
    return len(s) >= 15 and s.lower() not in BAD_SUBJECTS


def check_ledger_record(f):
    """الجزء الأول: كل عملية مكتوبة، صغيرها وكبيرها، والكتابة تنفع سجل."""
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
        return UNKNOWN, "مفيش سجل يتقاس: مش مستودع git ومفيش دفتر فهرس بأسماء الملفات", ms
    if f["is_git"] and total == 0:
        return UNKNOWN, "المستودع بلا كوميتات: مفيش سجل مكتوب", ms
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
        return BROKEN, "، ".join(problems), ms
    if f["is_git"]:
        return VERIFIED, f"{total} عملية مكتوبة في سلسلة واحدة ملحقة فقط، و{ratio}٪ منها بتقول ايه اللي اتغير", ms
    return VERIFIED, f"دفتر فهرس بيغطي {cov}٪ من {f['register_total']} ملف", ms


def check_ledger_witness(f):
    """الجزء التاني: أرقام الشاهد تُعرض ولا تحكم.

    القرار: الشاهد رقم بيتعرض بس — مش بيتأكد من مصدر خارجي، ومش بيحتاج توكن، ومش بيقلب
    حكم القاعدة. السجل والضمان هما اللي بيحكموا؛ الشاهد بيقول أرقامه ويعدي.
    """
    machine = 1 if (f["ci_present"] and f["ci_on_change"]) else 0
    human = f["review_records"]
    ms = [
        metric("ci_configs", 1 if f["ci_present"] else 0, "0/1",
               "أضف .github/workflows/ci.yml يشتغل على push"),
        metric("machine_witness", machine, "0/1",
               "خلي الـCI يشتغل على push/pull_request، مش يدوي بس"),
        metric("verifier_entry_point", 1 if f["verifier_present"] else 0, "0/1",
               "أضف verify.sh (أو make check) يشغّل الفحص من غير ما الكاتب موجود"),
        metric("human_witness", human, "عدد",
               "سجّل مراجعة بتاريخ واسم في REVIEW.md أو approvals/"),
    ]
    reason = (f"شاهد آلي {machine}، وفحص بأمر واحد {1 if f['verifier_present'] else 0}، "
              f"و{human} سطر مراجعة مسجّل في المستودع")
    return None, reason, ms


def check_ledger_guarantee(f):
    """الجزء التالت: ضمان محفوظ يحسم الخلاف لما الشاهد ما يبقاش متاح."""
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
        return VERIFIED, "مفيش أصول ثنائية محفوظة، فمفيش حاجة محتاجة رهن", ms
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
        return BROKEN, "، ".join(problems), ms
    return VERIFIED, f"{f['checksum_entries']} بصمة مطابقة دلوقتي وبتتشيك آليًا", ms


LEDGER_PARTS = ("السجل", "الشاهد", "الضمان")


def combine_ledger(parts):
    """قاعدة واحدة من تلات أجزاء: الحكم للأسوأ، والسبب بيقول أي جزء وقع."""
    # The witness returns no verdict: it reports numbers and the record and the guarantee judge.
    verdicts = [v for v, _, _ in parts if v is not None]
    if BROKEN in verdicts:
        verdict = BROKEN
    elif UNKNOWN in verdicts:
        verdict = UNKNOWN
    else:
        verdict = VERIFIED
    bits, metrics = [], []
    for label, (v, reason, ms) in zip(LEDGER_PARTS, parts):
        bits.append(f"{label}: {reason}" if v != UNKNOWN else f"{label}: مش مقاسة — {reason}")
        metrics.extend(ms)
    return {
        "id": LEDGER_ID, "key": LEDGER_KEY,
        "title": LEDGER_TITLES[LEDGER_KEY], "title_en": LEDGER_TITLES_EN[LEDGER_KEY],
        "verdict": verdict, "reason": " | ".join(bits), "metrics": metrics,
        "witness": "سطر في السجل لكل عملية + شاهد بيشوف + بصمة حد بيشيكها",
        "source": "https://www.rfc-editor.org/rfc/rfc3161 · https://csrc.nist.gov/pubs/sp/800/92/final",
    }


def check_ledger(facts, git=None):
    lf = collect_ledger_facts(facts["root"], git=git)
    return combine_ledger([check_ledger_record(lf), check_ledger_witness(lf), check_ledger_guarantee(lf)])


def measure(root, git=None, protection=None, label=None, online=None, family="all", facts=None,
            scorecard=None, only=None):
    """التقرير كله: تلات عائلات، كل واحدة بأرقامها وحكمها."""
    facts = facts if facts is not None else collect_facts(root, git=git)
    if online is None and protection is not None:
        online = {"branch_protection": protection}
    online = online or None
    protection_value = protection if protection is not None else (online or {}).get("branch_protection")

    code = [
        check_multiplicity(facts),
        check_attribution(facts),
        check_execution(facts),
        check_canonical(facts),
        check_original(facts),
        check_authorization(facts, protection=protection_value),
        check_supply_chain(facts, scorecard=scorecard),
        check_asvs(facts),
        check_agent(facts),
        check_restore(facts),
    ]
    account = [
        check_owner_two_factor(facts, online),
        check_push_accounts_two_factor(facts, online),
    ]
    secrets = [
        check_no_secret_in_history(facts),
        check_no_personal_email_in_public(facts, online),
        check_revoke_before_rewrite(facts),
    ]
    ledger = [check_ledger(facts)]

    families = []
    for fid, rules in ((FAMILY_CODE, code), (FAMILY_ACCOUNT, account),
                       (FAMILY_SECRETS, secrets), (FAMILY_LEDGER, ledger)):
        families.append({
            "id": fid,
            "title": FAMILY_TITLES[fid],
            "title_en": FAMILY_TITLES_EN[fid],
            "rules": rules,
            "summary": _counts(rules),
        })
    if family != "all":
        families = [fam for fam in families if fam["id"] == family]
    if only:
        wanted = set(only)
        for fam in families:
            fam["rules"] = [r for r in fam["rules"] if r["key"] in wanted]
            fam["summary"] = _counts(fam["rules"])
        families = [fam for fam in families if fam["rules"]]

    all_rules = [r for fam in families for r in fam["rules"]]
    return {
        "tool": "measure.py",
        "version": VERSION,
        "target": label or os.path.abspath(root),
        "families": families,
        "rules": code,                      # توافق: عائلة الكود كاملة
        "summary": _counts(code),           # إجمالي عائلة الكود
        "summary_all": _counts(all_rules),  # إجمالي العائلات المعروضة
        "family_filter": family,
    }


def render_text(report):
    out = []
    out.append(f"قواعد الأمان — {report['target']}")
    out.append(f"measure.py {report['version']}")
    out.append("")
    for fam in report["families"]:
        width = max([40] + [len(r["title"]) + 8 for r in fam["rules"]])
        out.append(f"== {fam['title']}")
        out.append("  #  القاعدة".ljust(width) + "الحكم")
        for r in fam["rules"]:
            head = f"  {r['id']}  {r['title']}"
            out.append(head.ljust(width) + VERDICT_AR[r["verdict"]])
        s = fam["summary"]
        out.append(f"  الإجمالي: اتحققت {s['verified']} · اتكسرت {s['broken']} · مش قابلة للقياس {s['unknown']}")
        out.append("")
    total = report["summary_all"]
    out.append(f"الإجمالي الكلي: اتحققت {total['verified']} · اتكسرت {total['broken']} · مش قابلة للقياس {total['unknown']}")
    out.append("")
    out.append("التفاصيل وأمر الإصلاح لكل رقم")
    for fam in report["families"]:
        out.append(f"--- {fam['title']}")
        for r in fam["rules"]:
            out.append(f"{r['id']}) {r['title']} — {VERDICT_AR[r['verdict']]}")
            out.append(f"   السبب: {r['reason']}")
            for m in r["metrics"]:
                note = f" ({m['note']})" if m.get("note") else ""
                out.append(f"   {m['name']} = {m['value']} {m['unit']}{note}")
                out.append(f"      → {m['fix']}")
    return "\n".join(out)


def main(argv=None):
    ap = argparse.ArgumentParser(description="أداة قياس واحدة لقواعد الأمان: الكود والحساب والأسرار")
    ap.add_argument("path", nargs="?", default=".", help="مسار المشروع")
    ap.add_argument("--json", action="store_true", help="مخرَج للماكينة")
    ap.add_argument("--online", action="store_true",
                    help="اقرأ حماية الفرع والعاملين وظهور المستودع من GitHub (محتاج GITHUB_TOKEN)")
    ap.add_argument("--label", default=None, help="اسم بديل للهدف في التقرير (عشان المخرجات تفضل ثابتة)")
    ap.add_argument("--family", default="all", choices=["all", FAMILY_CODE, FAMILY_ACCOUNT, FAMILY_SECRETS, FAMILY_LEDGER],
                    help="اعرض عائلة واحدة بس (الافتراضي: كل العائلات)")
    ap.add_argument("--history-cap", type=int, default=HISTORY_CAP_BYTES,
                    help="أقصى بايتات تتقرا من تاريخ git في فحص الأسرار")
    ap.add_argument("--only", action="append", metavar="KEY",
                    help="قاعدة واحدة بمفتاحها (multiplicity، supply_chain، asvs_pack، agent، restore…)، وتتكرر")
    ap.add_argument("--restore-test", action="store_true",
                    help="استرجاع حقيقي من الـremote على آخر وسم، وبيتسجل في RESTORE.log")
    ap.add_argument("--mirrors", action="append", metavar="HOST",
                    help="مستضيف مرآة تانية (أو رابطها)، بيتكرر. من غير الخيار ده القاعدة ١ بتطلع "
                         "«مش قابلة للقياس» لما المستودع شايف مستضيف واحد، مش «مكسورة»")
    args = ap.parse_args(argv)

    root = args.path
    if not os.path.isdir(root):
        sys.stderr.write(f"مفيش مسار بالاسم ده: {root}\n")
        return 2

    if args.only:
        known = (set(RULE_TITLES) | {key for _, key, _ in ACCOUNT_RULES}
                 | {key for _, key, _ in SECRET_RULES} | {LEDGER_KEY})
        unknown = [k for k in args.only if k not in known]
        if unknown:
            sys.stderr.write(f"مفتاح قاعدة مش معروف: {'، '.join(unknown)}. المتاح: {'، '.join(sorted(known))}\n")
            return 2

    if args.restore_test:
        return run_restore_test(root)

    facts = collect_facts(root, history_cap=args.history_cap)
    if args.mirrors:
        given = []
        for m in args.mirrors:
            m = m.strip()
            if not m:
                continue
            given.append(m if "://" in m or m.startswith("git@") else "https://" + m)
        facts["mirrors"] = given
        facts["mirrors_given"] = bool(given)
    online = None
    scorecard = None
    if args.online:
        online = fetch_online_facts(facts, os.environ.get("GITHUB_TOKEN", ""))
        scorecard = fetch_scorecard(facts)

    report = measure(root, label=args.label, online=online, family=args.family, facts=facts,
                     scorecard=scorecard, only=args.only)
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True))
    else:
        print(render_text(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
