#!/usr/bin/env python3
"""Canonical name for the N4 music display tool.

The implementation lives in n3_music.py so existing tests keep working.
Display only: this does not change the cipher or format.

Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.
"""

from __future__ import annotations

import sys

from n3_music import main  # noqa: F401
from n3_music import *  # re-export for "import n4_music"


if __name__ == "__main__":
    sys.exit(main())
