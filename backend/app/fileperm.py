"""Owner-only protection for database files, backups, restored copies and the key file.

POSIX (Linux/macOS): mode 0600 for files and 0700 for directories.
Windows: chmod only toggles the read-only flag, so the protection is an ACL instead:
inheritance is removed and only the current account, SYSTEM and the local Administrators group
keep access. Directories get inheritable entries so the SQLite -wal/-shm files and new backups
created inside them get the same ACL.

`is_private()` checks the real state (mode bits or the actual DACL) and is what the tests and the
system page use, so a status shown as "private" reflects the file system, not an assumption.
"""
from __future__ import annotations

import logging
import os
import stat
import subprocess
import sys

log = logging.getLogger(__name__)

IS_WINDOWS = sys.platform == "win32"
SID_SYSTEM = "S-1-5-18"
SID_ADMINS = "S-1-5-32-544"
_done: set[str] = set()


# ------------------------------------------------------------------ public API

def restrict_file(path: str | os.PathLike) -> bool:
    return _restrict(os.fspath(path), is_dir=False)


def restrict_dir(path: str | os.PathLike) -> bool:
    return _restrict(os.fspath(path), is_dir=True)


def is_private(path: str | os.PathLike) -> tuple[bool, str]:
    """(True, detail) when only the owner (plus SYSTEM/Administrators on Windows) can access it."""
    p = os.fspath(path)
    if not os.path.exists(p):
        return False, "missing"
    if IS_WINDOWS:
        try:
            return _win_check(p)
        except Exception as exc:  # noqa: BLE001 - report, never pretend
            return False, f"ACL could not be read: {exc}"
    mode = stat.S_IMODE(os.stat(p).st_mode)
    return mode & 0o077 == 0, oct(mode)


# ------------------------------------------------------------------ implementation

def _restrict(p: str, is_dir: bool) -> bool:
    if not os.path.exists(p):
        return False
    if IS_WINDOWS:
        key = os.path.normcase(os.path.abspath(p))
        if key in _done:
            return True
        ok = _win_apply(p, is_dir)
        if ok:
            _done.add(key)
        return ok
    try:
        want = 0o700 if is_dir else 0o600
        if stat.S_IMODE(os.stat(p).st_mode) & 0o077:
            os.chmod(p, want)
        return True
    except OSError as exc:
        log.warning("Could not restrict permissions on %s: %s", p, exc)
        return False


def windows_commands(p: str, is_dir: bool, user_sid: str) -> list[list[str]]:
    """icacls invocations (separate function so the exact ACL can be unit-tested anywhere)."""
    perm = "(OI)(CI)(F)" if is_dir else "(F)"
    return [
        ["icacls", p, "/inheritance:r", "/grant:r",
         f"*{user_sid}:{perm}", f"*{SID_SYSTEM}:{perm}", f"*{SID_ADMINS}:{perm}"],
        # broad groups that may hold explicit (non-inherited) entries
        ["icacls", p, "/remove:g", "*S-1-1-0", "*S-1-5-11", "*S-1-5-32-545"],
    ]


def _win_apply(p: str, is_dir: bool) -> bool:
    try:
        sid = _win_current_sid()
        for cmd in windows_commands(p, is_dir, sid):
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=30,
                               creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            if r.returncode != 0:
                log.warning("icacls failed on %s: %s", p, (r.stderr or r.stdout).strip()[:200])
                return False
        ok, detail = _win_check(p)
        if not ok:
            log.warning("ACL on %s is still not private after icacls: %s", p, detail)
        return ok
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not set an owner-only ACL on %s: %s", p, exc)
        return False


def _win_current_sid() -> str:
    import ctypes
    from ctypes import wintypes
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    token = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), 0x0008, ctypes.byref(token)):
        raise OSError(ctypes.get_last_error(), "OpenProcessToken")
    try:
        n = wintypes.DWORD()
        advapi32.GetTokenInformation(token, 1, None, 0, ctypes.byref(n))  # TokenUser
        buf = ctypes.create_string_buffer(n.value)
        if not advapi32.GetTokenInformation(token, 1, buf, n, ctypes.byref(n)):
            raise OSError(ctypes.get_last_error(), "GetTokenInformation")
        psid = ctypes.cast(buf, ctypes.POINTER(ctypes.c_void_p))[0]
        return _sid_str(psid)
    finally:
        kernel32.CloseHandle(token)


def _sid_str(psid) -> str:
    import ctypes
    from ctypes import wintypes
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    out = wintypes.LPWSTR()
    if not advapi32.ConvertSidToStringSidW(ctypes.c_void_p(psid), ctypes.byref(out)):
        raise OSError(ctypes.get_last_error(), "ConvertSidToStringSidW")
    try:
        return out.value
    finally:
        ctypes.WinDLL("kernel32").LocalFree(out)


def _win_check(p: str) -> tuple[bool, str]:
    """Read the real DACL: it must be protected (no inheritance) and grant access only to
    the current account, SYSTEM and Administrators."""
    import ctypes
    from ctypes import wintypes
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    class ACL(ctypes.Structure):
        _fields_ = [("AclRevision", ctypes.c_ubyte), ("Sbz1", ctypes.c_ubyte), ("AclSize", wintypes.WORD),
                    ("AceCount", wintypes.WORD), ("Sbz2", wintypes.WORD)]

    class ACE_HEADER(ctypes.Structure):
        _fields_ = [("AceType", ctypes.c_ubyte), ("AceFlags", ctypes.c_ubyte), ("AceSize", wintypes.WORD)]

    dacl = ctypes.POINTER(ACL)()
    sd = ctypes.c_void_p()
    rc = advapi32.GetNamedSecurityInfoW(ctypes.c_wchar_p(p), 1, 0x4, None, None, ctypes.byref(dacl), None, ctypes.byref(sd))
    if rc != 0:
        raise OSError(rc, "GetNamedSecurityInfoW")
    try:
        if not dacl:
            return False, "no DACL (everyone has access)"
        control, rev = wintypes.WORD(), wintypes.DWORD()
        advapi32.GetSecurityDescriptorControl(sd, ctypes.byref(control), ctypes.byref(rev))
        protected = bool(control.value & 0x1000)  # SE_DACL_PROTECTED
        allowed = {_win_current_sid(), SID_SYSTEM, SID_ADMINS}
        others = []
        for i in range(dacl.contents.AceCount):
            ace = ctypes.c_void_p()
            if not advapi32.GetAce(dacl, i, ctypes.byref(ace)):
                raise OSError(ctypes.get_last_error(), "GetAce")
            hdr = ctypes.cast(ace, ctypes.POINTER(ACE_HEADER)).contents
            if hdr.AceType != 0:  # only ACCESS_ALLOWED entries grant access
                continue
            sid = _sid_str(ace.value + 8)  # header (4) + mask (4), then the SID
            if sid not in allowed:
                others.append(sid)
        if not protected:
            return False, "inherits permissions from its folder"
        if others:
            return False, "other accounts have access: " + ", ".join(sorted(set(others)))
        return True, "owner-only ACL"
    finally:
        kernel32.LocalFree(sd)
