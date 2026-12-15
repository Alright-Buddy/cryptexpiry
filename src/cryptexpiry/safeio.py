"""Reading files from a repository that may not be friendly.

cryptexpiry often runs in CI on code it didn't write, such as a pull request from a
stranger. Everything in that repository is untrusted, including what its files
*are*:

- A symlink can point outside the repository (`notes.py -> ~/.ssh/id_rsa`), and
  lines from the target would end up in a report that may be public.
- A FIFO or a device (`/dev/zero`) would hang the scan or never end.
- A file can grow or be swapped between the size check and the read.

So every file found while walking a repository is read through here: symlinks
are not followed, only regular files are read, opening never blocks, and no
more than `limit` bytes are read whatever the file claims.
"""

from __future__ import annotations

import os
import stat
from typing import Optional

_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_BINARY = getattr(os, "O_BINARY", 0)


def links_elsewhere(path: str) -> bool:
    """A folder that is really a link: a symlink, or a Windows junction (which
    os.path.islink doesn't report; os.path.isjunction exists from Python 3.12)."""
    is_junction = getattr(os.path, "isjunction", None)
    try:
        return os.path.islink(path) or bool(is_junction and is_junction(path))
    except (OSError, ValueError):
        return True


def regular_size(path: str, follow: bool = False) -> Optional[int]:
    """The size of a regular file, or None for symlinks (unless `follow`),
    folders, FIFOs, devices, sockets and anything that can't be read."""
    try:
        info = os.stat(path) if follow else os.lstat(path)
    except (OSError, ValueError):
        return None
    return info.st_size if stat.S_ISREG(info.st_mode) else None


def read_bytes(path: str, limit: int, follow: bool = False) -> Optional[bytes]:
    """Up to `limit` bytes of a regular file, or None if it isn't one."""
    flags = os.O_RDONLY | _NONBLOCK | _BINARY | (0 if follow else _NOFOLLOW)
    try:
        if not follow and not _NOFOLLOW and os.path.islink(path):
            return None  # no O_NOFOLLOW on this system (Windows): check by hand
        fd = os.open(path, flags)
    except (OSError, ValueError):
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None  # checked on the open file, so it can't be swapped in between
        chunks, remaining = [], limit
        while remaining > 0:
            chunk = os.read(fd, min(remaining, 1 << 20))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)
    except OSError:
        return None
    finally:
        os.close(fd)


def read_text(path: str, limit: int, follow: bool = False,
              encoding: str = "utf-8") -> Optional[str]:
    """Like read_bytes, decoded; newlines normalised as text mode would."""
    raw = read_bytes(path, limit, follow)
    if raw is None:
        return None
    text = raw.decode(encoding, errors="replace")
    if encoding == "utf-8" and text.startswith("﻿"):
        text = text[1:]  # a byte order mark isn't content
    return text.replace("\r\n", "\n").replace("\r", "\n")


def write_text(path: str, text: str) -> None:
    """Write a report or baseline. If `path` is a symlink (say, planted in a pull
    request), the link itself is replaced; the file it points to is never
    written. Writing to a temporary file first and renaming it also means a
    reader never sees a half-written report."""
    folder = os.path.dirname(os.path.abspath(path))
    temporary = os.path.join(folder, f".{os.path.basename(path)}.{os.getpid()}.tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _BINARY | _NOFOLLOW
    fd = os.open(temporary, flags, 0o644)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as handle:
            handle.write(text)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise
