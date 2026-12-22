#!/bin/sh
# أمر واحد: اختبارات الأداة، ثم قياس المستودع على نفسه، ثم العينة الحقيقية.
set -e
cd "$(dirname "$0")"
echo "== 1/3 اختبارات الأداة"
python3 -m unittest discover -s tests
echo
echo "== 2/3 قياس المستودع على نفسه"
python3 measure.py .
echo
echo "== 3/3 العينة الحقيقية"
./sample/run.sh
echo
echo "تمام."
