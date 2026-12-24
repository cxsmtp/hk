"""Take over and remove the agent's ProgramData folders without following links.

``C:\\ProgramData`` lets every user create folders, and the creator owns what it creates. A standard user can
therefore make ``C:\\ProgramData\\Hawk\\EndpointAgent`` before the agent is installed, keep ownership (and with it
WRITE_DAC) after an ACL rewrite, plant files the SYSTEM service would trust, or turn a folder into a junction so a
SYSTEM write, ACL change or delete lands somewhere else.

So the MSI's custom action does not trust what it finds:

* each folder and file is opened by handle with ``FILE_FLAG_OPEN_REPARSE_POINT`` (the link itself, never its
  target), with SeBackup/SeRestore/SeTakeOwnership enabled so an attacker's DACL cannot lock SYSTEM out;
* its attributes and owner are read through that handle, then its owner is set to SYSTEM and its DACL to
  SYSTEM + Administrators only (protected, so ProgramData's rules no longer apply) through the same handle;
* a link anywhere in the tree refuses the install; anything a user owned (or a file with extra hard links) is
  removed; parents are locked before their children are listed, so nothing new can be added meanwhile.

``remove_tree`` deletes without descending into links: a junction or symbolic link is removed as a link.

Off Windows (developer machines and the Linux test suite) ``PosixTreeOps`` gives the same contract with lstat and
chmod; tests pass their own ops.
"""

from __future__ import annotations

import os
import stat
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

SYSTEM_SID = "S-1-5-18"
ADMINISTRATORS_SID = "S-1-5-32-544"
TRUSTED_OWNERS = frozenset({SYSTEM_SID, ADMINISTRATORS_SID})
FILE_ATTRIBUTE_DIRECTORY = 0x10
FILE_ATTRIBUTE_REPARSE_POINT = 0x400
# Owner SYSTEM, group SYSTEM, protected DACL: SYSTEM and Administrators full control (inherited by children).
DIRECTORY_SDDL = "O:SYG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
FILE_SDDL = "O:SYG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)"


class TreeError(OSError):
    """The folder cannot be made safe. ``reason`` is a stable code; the message is static."""

    def __init__(self, reason: str, message: str) -> None:
        super().__init__(message)
        self.reason = reason


@dataclass(frozen=True)
class EntryInfo:
    """What an entry was *before* it was locked."""

    is_dir: bool
    is_reparse: bool
    owner_sid: str
    links: int = 1

    @property
    def trusted_owner(self) -> bool:
        return self.owner_sid in TRUSTED_OWNERS


class TreeOps(Protocol):
    def secure(self, path: Path) -> EntryInfo:
        """Open ``path`` without following links, report it, then (unless it is a link) lock it to SYSTEM."""

    def inspect(self, path: Path) -> EntryInfo:
        """Report ``path`` without following links and without changing it."""


def is_reparse(path: Path) -> bool:
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return False
    attributes = int(getattr(info, "st_file_attributes", 0) or 0)
    return stat.S_ISLNK(info.st_mode) or bool(attributes & FILE_ATTRIBUTE_REPARSE_POINT)


class PosixTreeOps:
    """Non-Windows stand-in: root or the current user count as trusted; locking is chmod."""

    def _info(self, path: Path) -> EntryInfo:
        info = os.lstat(path)
        trusted = info.st_uid in {0, os.getuid()} if hasattr(os, "getuid") else True
        return EntryInfo(
            is_dir=stat.S_ISDIR(info.st_mode),
            is_reparse=is_reparse(path),
            owner_sid=SYSTEM_SID if trusted else f"uid:{info.st_uid}",
            links=int(info.st_nlink) if not stat.S_ISDIR(info.st_mode) else 1,
        )

    def inspect(self, path: Path) -> EntryInfo:
        return self._info(path)

    def secure(self, path: Path) -> EntryInfo:
        info = self._info(path)
        if not info.is_reparse:
            os.chmod(path, 0o700 if info.is_dir else 0o600)
        return info


class WindowsTreeOps:  # pragma: no cover - exercised on Windows by scripts/windows/test_user_mode_msi.ps1
    """Handle-based owner/DACL changes through advapi32, never following a reparse point."""

    _READ_CONTROL = 0x00020000
    _WRITE_DAC = 0x00040000
    _WRITE_OWNER = 0x00080000
    _FILE_READ_ATTRIBUTES = 0x0080
    _SHARE_ALL = 0x7
    _OPEN_EXISTING = 3
    _BACKUP_SEMANTICS = 0x02000000
    _OPEN_REPARSE_POINT = 0x00200000
    _SE_FILE_OBJECT = 1
    _OWNER = 0x1
    _GROUP = 0x2
    _DACL = 0x4
    _PROTECTED_DACL = 0x80000000

    def __init__(self) -> None:
        import ctypes
        from ctypes import wintypes

        self._ctypes = ctypes
        self._wt = wintypes
        self._k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self._adv = ctypes.WinDLL("advapi32", use_last_error=True)
        self._k32.CreateFileW.restype = wintypes.HANDLE
        self._k32.CreateFileW.argtypes = [
            wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
            wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
        ]
        self._k32.CloseHandle.argtypes = [wintypes.HANDLE]
        self._k32.LocalFree.argtypes = [ctypes.c_void_p]
        self._k32.LocalFree.restype = ctypes.c_void_p
        self._adv.GetSecurityInfo.restype = wintypes.DWORD
        self._adv.GetSecurityInfo.argtypes = [
            wintypes.HANDLE, ctypes.c_int, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p),
        ]
        self._adv.SetSecurityInfo.restype = wintypes.DWORD
        self._adv.SetSecurityInfo.argtypes = [
            wintypes.HANDLE, ctypes.c_int, wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p,
            ctypes.c_void_p, ctypes.c_void_p,
        ]
        self._adv.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
        self._adv.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
            wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p,
        ]
        self._adv.GetSecurityDescriptorOwner.argtypes = [
            ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.BOOL),
        ]
        self._adv.GetSecurityDescriptorGroup.argtypes = [
            ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.BOOL),
        ]
        self._adv.GetSecurityDescriptorDacl.argtypes = [
            ctypes.c_void_p, ctypes.POINTER(wintypes.BOOL), ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(wintypes.BOOL),
        ]

        class _FileTime(ctypes.Structure):
            _fields_ = [("low", wintypes.DWORD), ("high", wintypes.DWORD)]

        class _HandleInfo(ctypes.Structure):
            _fields_ = [
                ("attributes", wintypes.DWORD),
                ("created", _FileTime),
                ("accessed", _FileTime),
                ("written", _FileTime),
                ("volume", wintypes.DWORD),
                ("size_high", wintypes.DWORD),
                ("size_low", wintypes.DWORD),
                ("links", wintypes.DWORD),
                ("index_high", wintypes.DWORD),
                ("index_low", wintypes.DWORD),
            ]

        self._HandleInfo = _HandleInfo
        self._k32.GetFileInformationByHandle.argtypes = [wintypes.HANDLE, ctypes.POINTER(_HandleInfo)]
        self._enable_privileges()

    def _enable_privileges(self) -> None:
        ctypes, wt = self._ctypes, self._wt

        class _Luid(ctypes.Structure):
            _fields_ = [("low", wt.DWORD), ("high", wt.LONG)]

        class _Privileges(ctypes.Structure):
            _fields_ = [("count", wt.DWORD), ("luid", _Luid), ("attributes", wt.DWORD)]

        token = wt.HANDLE()
        # Declare every signature: without argtypes ctypes passes a Python int as a 32-bit C int, and the
        # pseudo-handle from GetCurrentProcess (-1 as a 64-bit pointer) overflows it.
        self._k32.GetCurrentProcess.restype = wt.HANDLE
        self._k32.GetCurrentProcess.argtypes = []
        self._adv.OpenProcessToken.restype = wt.BOOL
        self._adv.OpenProcessToken.argtypes = [wt.HANDLE, wt.DWORD, ctypes.POINTER(wt.HANDLE)]
        self._adv.LookupPrivilegeValueW.restype = wt.BOOL
        self._adv.LookupPrivilegeValueW.argtypes = [wt.LPCWSTR, wt.LPCWSTR, ctypes.POINTER(_Luid)]
        self._adv.AdjustTokenPrivileges.restype = wt.BOOL
        self._adv.AdjustTokenPrivileges.argtypes = [
            wt.HANDLE,
            wt.BOOL,
            ctypes.POINTER(_Privileges),
            wt.DWORD,
            ctypes.c_void_p,
            ctypes.c_void_p,
        ]
        if not self._adv.OpenProcessToken(self._k32.GetCurrentProcess(), 0x0028, ctypes.byref(token)):
            return
        try:
            for name in ("SeRestorePrivilege", "SeBackupPrivilege", "SeTakeOwnershipPrivilege"):
                luid = _Luid()
                if not self._adv.LookupPrivilegeValueW(None, name, ctypes.byref(luid)):
                    continue
                wanted = _Privileges(1, luid, 0x2)
                self._adv.AdjustTokenPrivileges(token, False, ctypes.byref(wanted), 0, None, None)
        finally:
            self._k32.CloseHandle(token)

    def _open(self, path: Path, *, write: bool):
        rights = self._READ_CONTROL | self._FILE_READ_ATTRIBUTES
        if write:
            rights |= self._WRITE_DAC | self._WRITE_OWNER
        handle = self._k32.CreateFileW(
            str(path), rights, self._SHARE_ALL, None, self._OPEN_EXISTING,
            self._BACKUP_SEMANTICS | self._OPEN_REPARSE_POINT, None,
        )
        if handle in (None, self._wt.HANDLE(-1).value):
            raise TreeError("data_folder_unreadable", "a data folder entry could not be opened")
        return handle

    def _describe(self, handle) -> EntryInfo:
        ctypes = self._ctypes
        info = self._HandleInfo()
        if not self._k32.GetFileInformationByHandle(handle, ctypes.byref(info)):
            raise TreeError("data_folder_unreadable", "a data folder entry could not be read")
        owner = ctypes.c_void_p()
        descriptor = ctypes.c_void_p()
        status = self._adv.GetSecurityInfo(
            handle, self._SE_FILE_OBJECT, self._OWNER, ctypes.byref(owner), None, None, None,
            ctypes.byref(descriptor),
        )
        if status != 0:
            raise TreeError("data_folder_unreadable", "a data folder owner could not be read")
        try:
            text = self._wt.LPWSTR()
            if not self._adv.ConvertSidToStringSidW(owner, ctypes.byref(text)):
                raise TreeError("data_folder_unreadable", "a data folder owner could not be read")
            try:
                sid = str(text.value or "")
            finally:
                self._k32.LocalFree(text)
        finally:
            self._k32.LocalFree(descriptor)
        return EntryInfo(
            is_dir=bool(info.attributes & FILE_ATTRIBUTE_DIRECTORY),
            is_reparse=bool(info.attributes & FILE_ATTRIBUTE_REPARSE_POINT),
            owner_sid=sid,
            links=int(info.links or 1),
        )

    def _lock(self, handle, *, directory: bool) -> None:
        ctypes, wt = self._ctypes, self._wt
        descriptor = ctypes.c_void_p()
        sddl = DIRECTORY_SDDL if directory else FILE_SDDL
        if not self._adv.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, ctypes.byref(descriptor), None):
            raise TreeError("data_folder_lock_failed", "the data folder could not be locked")
        try:
            owner, group, dacl = ctypes.c_void_p(), ctypes.c_void_p(), ctypes.c_void_p()
            defaulted, present = wt.BOOL(), wt.BOOL()
            self._adv.GetSecurityDescriptorOwner(descriptor, ctypes.byref(owner), ctypes.byref(defaulted))
            self._adv.GetSecurityDescriptorGroup(descriptor, ctypes.byref(group), ctypes.byref(defaulted))
            self._adv.GetSecurityDescriptorDacl(
                descriptor, ctypes.byref(present), ctypes.byref(dacl), ctypes.byref(defaulted)
            )
            status = self._adv.SetSecurityInfo(
                handle, self._SE_FILE_OBJECT,
                self._OWNER | self._GROUP | self._DACL | self._PROTECTED_DACL,
                owner, group, dacl, None,
            )
            if status != 0:
                raise TreeError("data_folder_lock_failed", "the data folder could not be locked")
        finally:
            self._k32.LocalFree(descriptor)

    def inspect(self, path: Path) -> EntryInfo:
        handle = self._open(path, write=False)
        try:
            return self._describe(handle)
        finally:
            self._k32.CloseHandle(handle)

    def secure(self, path: Path) -> EntryInfo:
        handle = self._open(path, write=True)
        try:
            info = self._describe(handle)
            if not info.is_reparse:
                self._lock(handle, directory=info.is_dir)
            return info
        finally:
            self._k32.CloseHandle(handle)


def default_ops() -> TreeOps:
    return WindowsTreeOps() if sys.platform == "win32" else PosixTreeOps()


def _remove_link(path: Path) -> None:
    # A directory junction / directory symlink is removed with rmdir, a file symlink with unlink; neither touches
    # the target.
    try:
        os.rmdir(path)
    except NotADirectoryError:
        os.unlink(path)
    except OSError:
        os.unlink(path)


def remove_tree(path: Path) -> None:
    """Delete ``path`` and what is under it, removing links as links and never descending into them."""

    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return
    if is_reparse(path):
        _remove_link(path)
        return
    if not stat.S_ISDIR(info.st_mode):
        os.unlink(path)
        return
    with os.scandir(path) as entries:
        children = [Path(entry.path) for entry in entries]
    for child in children:
        try:
            remove_tree(child)
        except OSError:
            pass
    os.rmdir(path)


def take_over(data_dir: Path, *, ops: TreeOps | None = None) -> dict[str, int]:
    """Make ``data_dir`` and its parent safe for SYSTEM to use. Raises TreeError (install refused) when it cannot.

    Returns counts for the install summary (no paths, no secrets).
    """

    ops = ops or default_ops()
    removed = 0
    trusted_dir = True
    for directory in (data_dir.parent, data_dir):
        try:
            os.mkdir(directory)
        except FileExistsError:
            pass
        before = ops.secure(directory)
        if before.is_reparse or not before.is_dir:
            raise TreeError(
                "data_folder_is_link",
                "the Hawk data folder is a link or not a folder; delete C:\\ProgramData\\Hawk and install again",
            )
        after = ops.inspect(directory)
        if after.is_reparse or not after.is_dir or not after.trusted_owner:
            raise TreeError("data_folder_untrusted", "the Hawk data folder could not be given to SYSTEM")
        # Whoever owned the parent could have swapped the folder in, so both levels must have been ours.
        trusted_dir = trusted_dir and before.trusted_owner

    def sanitise(directory: Path, trusted: bool) -> None:
        # Top-down: each entry is locked to SYSTEM (through a no-follow handle) before it is listed or deleted, so
        # an attacker's DACL cannot stop the clean-up and nothing new can be added underneath meanwhile.
        nonlocal removed
        with os.scandir(directory) as entries:
            children = sorted(Path(entry.path) for entry in entries)
        for child in children:
            info = ops.secure(child)
            if info.is_reparse:
                raise TreeError(
                    "data_folder_contains_link",
                    "the Hawk data folder contains a link; delete C:\\ProgramData\\Hawk and install again",
                )
            untrusted = not trusted or not info.trusted_owner or (not info.is_dir and info.links > 1)
            try:
                if info.is_dir:
                    sanitise(child, not untrusted)
                    if untrusted:
                        os.rmdir(child)
                elif untrusted:
                    os.unlink(child)
            except OSError as exc:
                if isinstance(exc, TreeError):
                    raise
                raise TreeError("data_folder_cleanup_failed", "an untrusted entry in the Hawk data folder could not be removed") from exc
            if untrusted:
                removed += 1

    sanitise(data_dir, trusted_dir)
    return {"untrusted_entries_removed": removed, "data_folder_was_untrusted": int(not trusted_dir)}
