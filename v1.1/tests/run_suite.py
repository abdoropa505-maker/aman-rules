#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""بيشغّل مجموعة الاختبارات وبيتأكد إنها موجودة فعلًا.

`python3 -m unittest discover` بيفضل أخضر وهو بيدوّر على صفر اختبار: المجلد اتشال،
أو الملف ما اتحمّلش. الخطوة دي بتقع في الحالتين.
"""

import sys
import unittest

REQUIRED_MODULES = ("test_measure.", "test_mutation_gaps.")
MIN_TESTS = 60


def ids(suite):
    for t in suite:
        if isinstance(t, unittest.TestSuite):
            yield from ids(t)
        else:
            yield t.id()


def main():
    suite = unittest.TestLoader().discover("tests")
    found = list(ids(suite))
    print(f"discovered: {len(found)} tests")
    if len(found) < MIN_TESTS:
        print(f"::error::only {len(found)} tests discovered, expected at least {MIN_TESTS}")
        return 1
    missing = [m for m in REQUIRED_MODULES if not any(i.startswith(m) for i in found)]
    if missing:
        print(f"::error::these test modules are not being loaded: {'، '.join(missing)}")
        return 1
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
