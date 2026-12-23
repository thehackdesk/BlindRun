# Contributing

New red-flag rules are welcome. Each rule needs:
1. A pattern that fires on the dangerous form, not on comments about it.
2. A plain-language explanation a non-expert understands.
3. A test in `tests/test_blindrun.py`.

Run: `python3 -m unittest discover -s tests -v`
Keep it defensive, offline and dependency-free.
