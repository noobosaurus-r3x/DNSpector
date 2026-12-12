"""Console entry point. A missing dependency gets a clear message instead of a Python traceback."""

from __future__ import annotations

import importlib
import sys

PACKAGES = {"dns": "dnspython", "rich": "rich", "requests": "requests", "cryptography": "cryptography"}


def run() -> int:
    try:
        cli = importlib.import_module("dnspector.cli")
    except ModuleNotFoundError as exc:
        missing = (exc.name or "").split(".")[0]
        if not missing or missing == "dnspector":
            raise
        print(f"dnspector: the Python package '{PACKAGES.get(missing, missing)}' is not installed for {sys.executable}\n"
              f"  install the dependencies from the DNSpector folder with: {sys.executable} -m pip install -e .",
              file=sys.stderr)
        return 1
    return cli.main()
