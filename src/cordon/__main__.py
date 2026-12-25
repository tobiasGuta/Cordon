"""Allow invoking the CLI via `python -m cordon`."""

import sys

from cordon.cli import main

if __name__ == "__main__":
    sys.exit(main())
