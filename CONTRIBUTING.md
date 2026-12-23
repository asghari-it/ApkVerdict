# Contributing

Thanks for helping make APK verdicts clearer for everyone.

- **Brand registry** (`src/apkverdict/brands.py`): add brands only with a
  verifiable official package name, and cite where you verified it in the
  pull request. Never guess a package name — a wrong entry can accuse a
  genuine app or bless a fake one.
- **Permission catalog** (`src/apkverdict/permissions.py`): plain language
  first, both English and Persian. If you cannot write the Persian, say so
  in the PR and a maintainer will help.
- **Rules** (`src/apkverdict/rules.py`): every point of score must come
  from a named, readable finding. No black-box scoring.
- Run the tests before opening a PR:
  `python -m unittest discover -s tests -v`
- Keep the zero-dependency rule: standard library only.
