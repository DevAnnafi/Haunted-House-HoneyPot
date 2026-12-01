"""Entry point: ``python -m api serve`` / ``python -m api create-user``."""

import asyncio
import sys
import warnings

# psycopg's async API does not work on Windows' default Proactor event loop (tech.md).
# No-op on Linux. Must run before any event loop is created. The policy API is deprecated in
# Python 3.14+, where the selector loop is already the Windows default, so the call is a
# harmless no-op there and only its warning is silenced (same as tests/conftest.py).
if sys.platform == "win32":
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())

from api.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
