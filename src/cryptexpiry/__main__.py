"""`python -m cryptexpiry`.

Python puts the current folder first on the import path for `python -m`. Run
inside a repository being scanned, a file there named like a standard module
(json.py, say) would be imported instead of the real one and run its code.
Nothing has imported those modules yet at this point, so the current folder is
taken off the path before anything else is imported.

This can't help when the repository holds a whole `cryptexpiry/` folder: then
Python runs that instead of this file. So the safe ways to run cryptexpiry on code
you don't trust are the `cryptexpiry` command, or `python -P -m cryptexpiry`.
"""

import os
import sys

_here = os.getcwd()
sys.path[:] = [p for p in sys.path if p not in ("", ".", _here)]

from .cli import main  # noqa: E402  (after the path is cleaned, on purpose)

raise SystemExit(main())
