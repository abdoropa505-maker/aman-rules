#!/bin/sh
# عينة حقيقية: مستودعين عامين صغيرين، مثبتين على كوميت معين عشان الأرقام تفضل ثابتة.
# كودهم مش محفوظ في المستودع ده: بيتنسخ وقت التشغيل ويتشال بعدها.
set -e
cd "$(dirname "$0")"
ROOT="$(cd .. && pwd)"
WORK="$(pwd)/work"
rm -rf "$WORK"
mkdir -p "$WORK"

run_one() {  # $1 = owner/repo  $2 = commit  $3 = اسم قصير
    slug="$1"; commit="$2"; name="$3"
    dest="$WORK/$name"
    git clone -q "https://github.com/$slug.git" "$dest"
    git -C "$dest" checkout -q "$commit"
    label="$slug@$(echo "$commit" | cut -c1-7)"
    python3 "$ROOT/measure.py" "$dest" --label "$label" > "report-$name.txt"
    python3 "$ROOT/measure.py" "$dest" --label "$label" --json > "report-$name.json"
    printf '%s: %s — ' "$name" "$label"
    grep -m1 'الإجمالي الكلي' "report-$name.txt"
}

run_one octocat/Hello-World 7fd1a60b01f91b314f59955a4e4d4e80d8edf11d hello-world
run_one psf/requests 76dfda3dbbe33933fa68700320ad889a3b97aa6a requests

rm -rf "$WORK"
echo "المخرجات: sample/report-*.txt و sample/report-*.json"
