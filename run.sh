#!/bin/sh
# One command: the tool's tests, then this repository measured against itself, then the real sample.
set -e
cd "$(dirname "$0")"
echo "== 1/3 tests"
python3 -m unittest discover -s tests
echo
echo "== 2/3 this repository against itself"
python3 measure.py .
echo
echo "== 3/3 the real sample"
./sample/run.sh
echo
echo "done."
