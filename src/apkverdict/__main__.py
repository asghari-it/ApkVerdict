"""Allow ``python -m apkverdict``."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
