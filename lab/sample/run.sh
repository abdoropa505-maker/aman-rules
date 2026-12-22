#!/bin/sh
# عينة حقيقية: تلات مشاريع كود عامة + حالة مش كود، كلها مثبتة على كوميت
# عشان الأرقام تفضل زي ما هي مهما المستودع اتغير بعد كده.
# كودهم مش محفوظ في المستودع ده: بيتنسخ وقت التشغيل ويتشال بعدها.
set -e
cd "$(dirname "$0")"
ROOT="$(cd .. && pwd)"
WORK="$(pwd)/work"
rm -rf "$WORK"
mkdir -p "$WORK"

# المستودع ده على نفسه الأول. المخرَج بيتكتب بره المستودع الأول،
# عشان كتابة التقرير نفسه ما تبقاش «تغيير مش مكتوب في السجل» وقت القياس.
SELF="$(mktemp -d)"
python3 "$ROOT/measure.py" "$ROOT" --label "aman-rules-lab@self" > "$SELF/self.txt"
python3 "$ROOT/measure.py" "$ROOT" --label "aman-rules-lab@self" --json > "$SELF/self.json"
cp "$SELF/self.txt" report-self.txt
cp "$SELF/self.json" report-self.json
rm -rf "$SELF"
printf 'self: — '
grep -m1 'الإجمالي' report-self.txt

run_one() {  # $1 = owner/repo  $2 = commit  $3 = اسم قصير
    slug="$1"; commit="$2"; name="$3"
    dest="$WORK/$name"
    git clone -q "https://github.com/$slug.git" "$dest"
    git -C "$dest" checkout -q "$commit"
    label="$slug@$(echo "$commit" | cut -c1-7)"
    python3 "$ROOT/measure.py" "$dest" --label "$label" > "report-$name.txt"
    python3 "$ROOT/measure.py" "$dest" --label "$label" --json > "report-$name.json"
    printf '%s: %s — ' "$name" "$label"
    grep -m1 'الإجمالي' "report-$name.txt"
}

run_one octocat/Hello-World 7fd1a60b01f91b314f59955a4e4d4e80d8edf11d hello-world
run_one psf/requests 76dfda3dbbe33933fa68700320ad889a3b97aa6a requests
run_one pallets/flask 49943b5a94413a530761350f04e896f76e8d620e flask
run_one github/gitignore 2dd7806f98e9d52e8568c52afe126c0721f38dcf gitignore

rm -rf "$WORK"
echo "المخرجات: sample/report-*.txt و sample/report-*.json"
