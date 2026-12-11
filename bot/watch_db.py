# -*- coding: utf-8 -*-
"""按 local_id 水位从解密后的微信消息库读取新消息。"""
from __future__ import annotations

import hashlib
import importlib
import json
import os
import sqlite3
import sys
import time
from pathlib import Path

BOT_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(BOT_DIR)
PRIVATE_DIR = os.path.join(ROOT, "private")
STATE_PATH = os.path.join(PRIVATE_DIR, "watch_state.json")
KEY_PATH = os.path.join(PRIVATE_DIR, "key_windows.txt")
KEYS_DIR = os.path.join(PRIVATE_DIR, "keys")
DECRYPT_DIR = os.path.join(PRIVATE_DIR, "decrypted")

WD_ROOT = os.path.join(ROOT, "wechat_decrypt")
WD_COMMON = os.path.join(WD_ROOT, "scripts", "common")
WD_WINDOWS = os.path.join(WD_ROOT, "scripts", "windows")
EXTRACTED_KEY_PATH = os.path.join(WD_ROOT, "key_windows.txt")


def _ensure_import_paths():
    for path in (WD_ROOT, WD_COMMON, WD_WINDOWS):
        if path not in sys.path:
            sys.path.insert(0, path)


def apply_data_root(data_root: str | None):
    """Apply config.ini [wechat] data_root to WECHAT_DATA_ROOT / config glob."""
    _ensure_import_paths()
    import config as wd_config

    root = (data_root or "").strip()
    if root:
        root = os.path.expandvars(os.path.expanduser(root))
        os.environ["WECHAT_DATA_ROOT"] = root
        wd_config.WECHAT_DATA_GLOB = os.path.join(root, "*", "db_storage")
    elif "WECHAT_DATA_ROOT" in os.environ:
        # Keep existing env if config left blank.
        env_root = os.path.expandvars(os.path.expanduser(os.environ["WECHAT_DATA_ROOT"]))
        wd_config.WECHAT_DATA_GLOB = os.path.join(env_root, "*", "db_storage")


def _copy_extracted_key():
    """Copy wechat_decrypt/key_windows.txt onto the private key. Source stays."""
    if os.path.isfile(KEY_PATH) or not os.path.isfile(EXTRACTED_KEY_PATH):
        return
    os.makedirs(PRIVATE_DIR, exist_ok=True)
    with open(EXTRACTED_KEY_PATH, "rb") as source:
        data = source.read()
    tmp = KEY_PATH + ".tmp"
    with open(tmp, "wb") as target:
        target.write(data)
    os.replace(tmp, KEY_PATH)


_ACTIVE_KEY = None  # bytes of the account selected for this process
_SELECT_CACHE = None  # (signature, profile dict)


def _read_key_file(path: str) -> bytes:
    with open(path, encoding="ascii") as f:
        raw_hex = f.read().strip()
    raw = bytes.fromhex(raw_hex)
    if len(raw) != 32 or len(raw_hex) != 64:
        raise ValueError("raw key must be exactly 64 hexadecimal characters")
    return raw


def load_raw_key() -> bytes:
    if _ACTIVE_KEY is not None:
        return _ACTIVE_KEY
    _copy_extracted_key()
    if not os.path.isfile(KEY_PATH):
        raise FileNotFoundError(
            "missing private/key_windows.txt; place the WeChat DB raw key there first"
        )
    return _read_key_file(KEY_PATH)


def _store_account_key(account: str, raw: bytes) -> str:
    dest_dir = os.path.join(KEYS_DIR, account)
    dest = os.path.join(dest_dir, "key_windows.txt")
    if os.path.isfile(dest):
        return dest
    os.makedirs(dest_dir, exist_ok=True)
    tmp = dest + ".tmp"
    with open(tmp, "w", encoding="ascii") as f:
        f.write(raw.hex() + "\n")
    os.replace(tmp, dest)
    return dest


def _loose_key_paths() -> list[str]:
    paths = []
    for path in (KEY_PATH, EXTRACTED_KEY_PATH):
        if os.path.isfile(path) and path not in paths:
            paths.append(path)
    return paths


def _saved_key_files() -> list[str]:
    found = []
    if os.path.isdir(KEYS_DIR):
        for name in sorted(os.listdir(KEYS_DIR)):
            path = os.path.join(KEYS_DIR, name, "key_windows.txt")
            if os.path.isfile(path):
                found.append(path)
    return found


def self_wxid(account_dir: str) -> str:
    import re
    name = account_dir or ""
    matched = re.match(r"^(wxid_[0-9a-z]+)_[0-9a-f]+$", name, re.I)
    if matched:
        return matched.group(1)
    if "_" in name:
        return name.rsplit("_", 1)[0]
    return name


def _profile_label(nick: str, alias: str, wxid: str) -> str:
    if nick and alias:
        return "%s（微信号 %s）" % (nick, alias)
    if nick:
        return nick
    if alias:
        return alias
    return wxid or "未知账号"


def _read_self_profile(account: str, contact_path: str) -> dict:
    wxid = self_wxid(account)
    nick = ""
    alias = ""
    if os.path.isfile(contact_path):
        uri = Path(contact_path).resolve().as_uri() + "?mode=ro"
        try:
            con = sqlite3.connect(uri, uri=True)
            try:
                con.execute("PRAGMA query_only = ON;")
                row = con.execute(
                    "SELECT nick_name, alias FROM contact WHERE username = ? LIMIT 1;",
                    (wxid,),
                ).fetchone()
            finally:
                con.close()
            if row:
                nick = (row[0] or "").strip()
                alias = (row[1] or "").strip()
        except Exception:
            pass
    return {
        "account": account,
        "wxid": wxid,
        "nick": nick,
        "alias": alias,
        "label": _profile_label(nick, alias, wxid),
    }


def _decrypt_contact(raw: bytes, storage: str) -> str | None:
    decrypt_all = _load_decrypt_all()
    src = os.path.join(storage, "contact", "contact.db")
    if not os.path.isfile(src):
        return None
    account = os.path.basename(os.path.dirname(storage))
    dst = os.path.join(DECRYPT_DIR, account, "db_storage", "contact", "contact.db")
    try:
        ok = decrypt_all.decrypt_db(raw, src, dst)
    except Exception:
        return None
    if not ok or not os.path.isfile(dst):
        return None
    return dst


def _storage_for_key(raw: bytes) -> str | None:
    decrypt_all = _load_decrypt_all()
    roots = decrypt_all.find_storage_roots()
    matched = []
    for storage in roots:
        for db in _message_dbs(storage):
            if _raw_key_matches_db(decrypt_all, raw, db):
                matched.append(storage)
                break
    if len(matched) != 1:
        return None
    return matched[0]


def _catalog_profiles() -> list[dict]:
    """One profile per saved key. Loose key files are copied into private/keys/<account>/."""
    seen = set()
    profiles = []
    paths = _saved_key_files()
    for path in paths:
        try:
            raw = _read_key_file(path)
        except Exception:
            continue
        fp = hashlib.sha256(raw).hexdigest()
        if fp in seen:
            continue
        seen.add(fp)
        storage = _storage_for_key(raw)
        if not storage:
            continue
        account = os.path.basename(os.path.dirname(storage))
        contact = _decrypt_contact(raw, storage)
        profile = _read_self_profile(account, contact or "")
        profile["raw"] = raw
        profile["key_path"] = path
        profiles.append(profile)
    for path in _loose_key_paths():
        try:
            raw = _read_key_file(path)
        except Exception:
            continue
        fp = hashlib.sha256(raw).hexdigest()
        if fp in seen:
            continue
        storage = _storage_for_key(raw)
        if not storage:
            continue
        account = os.path.basename(os.path.dirname(storage))
        stored = _store_account_key(account, raw)
        seen.add(fp)
        contact = _decrypt_contact(raw, storage)
        profile = _read_self_profile(account, contact or "")
        profile["raw"] = raw
        profile["key_path"] = stored
        profiles.append(profile)
    return profiles


def match_profiles(wanted: str, profiles: list[dict]) -> tuple[dict | None, str]:
    """Pick one account by nickname or 微信号. Empty wanted uses the only saved key."""
    wanted = (wanted or "").strip()
    if not profiles:
        return None, "no saved keys"
    if not wanted:
        if len(profiles) == 1:
            return profiles[0], ""
        labels = ", ".join(p["label"] for p in profiles)
        return None, "account is empty and multiple keys exist: " + labels
    folded = wanted.casefold()
    hits = []
    for profile in profiles:
        names = [profile.get("nick") or "", profile.get("alias") or ""]
        if any(name and name.casefold() == folded for name in names):
            hits.append(profile)
    if len(hits) == 1:
        return hits[0], ""
    labels = ", ".join(p["label"] for p in profiles)
    if not hits:
        return None, "account %s matched none of: %s" % (wanted, labels)
    return None, "account %s matched more than one: %s" % (wanted, labels)


def activate_account(wanted: str, log=None) -> dict:
    """Select the key for config account and make load_raw_key return it."""
    global _ACTIVE_KEY, _KEY_ACCOUNT_CACHE, _SELECT_CACHE
    apply_data_root(os.environ.get("WECHAT_DATA_ROOT"))
    profiles = _catalog_profiles()
    signature = (
        (wanted or "").strip().casefold(),
        tuple(sorted(p["key_path"] for p in profiles)),
        tuple(hashlib.sha256(p["raw"]).hexdigest() for p in profiles),
    )
    if _SELECT_CACHE and _SELECT_CACHE[0] == signature:
        _ACTIVE_KEY = _SELECT_CACHE[1]["raw"]
        return _SELECT_CACHE[1]
    chosen, reason = match_profiles(wanted, profiles)
    if not chosen:
        raise RuntimeError(reason)
    _ACTIVE_KEY = chosen["raw"]
    _KEY_ACCOUNT_CACHE = None
    public = {k: v for k, v in chosen.items() if k != "raw"}
    public["raw"] = chosen["raw"]
    _SELECT_CACHE = (signature, public)
    if log:
        log("account %s" % chosen["label"])
    return public


def align_account(state: dict, account: str, log=None) -> dict:
    """Keep watermarks for the same account directory. A different account starts over."""
    if not isinstance(state, dict):
        state = {}
    sessions = state.get("sessions") if isinstance(state.get("sessions"), dict) else {}
    prev = state.get("account")
    if not prev:
        if log and sessions:
            log("account bound %s, keep watermarks" % account)
        return {"account": account, "sessions": sessions}
    if prev != account:
        if log:
            log("account changed %s -> %s, reset watermarks" % (prev, account))
        return {"account": account, "sessions": {}}
    return {"account": account, "sessions": sessions}


def _pids_locking(path: str) -> set[int]:
    """Process ids that have this file open, via Restart Manager. Empty on failure."""
    if not path or not os.path.isfile(path):
        return set()
    import ctypes
    from ctypes import wintypes

    rstrtmgr = ctypes.WinDLL("rstrtmgr", use_last_error=True)
    CCH_RM_SESSION_KEY = 32
    CCH_RM_MAX_APP_NAME = 255
    CCH_RM_MAX_SVC_NAME = 63
    ERROR_MORE_DATA = 234

    class FILETIME(ctypes.Structure):
        _fields_ = [("dwLowDateTime", wintypes.DWORD), ("dwHighDateTime", wintypes.DWORD)]

    class RM_UNIQUE_PROCESS(ctypes.Structure):
        _fields_ = [("dwProcessId", wintypes.DWORD), ("ProcessStartTime", FILETIME)]

    class RM_PROCESS_INFO(ctypes.Structure):
        _fields_ = [
            ("Process", RM_UNIQUE_PROCESS),
            ("strAppName", wintypes.WCHAR * (CCH_RM_MAX_APP_NAME + 1)),
            ("strServiceShortName", wintypes.WCHAR * (CCH_RM_MAX_SVC_NAME + 1)),
            ("ApplicationType", wintypes.DWORD),
            ("AppStatus", wintypes.ULONG),
            ("TSSessionId", wintypes.DWORD),
            ("bRestartable", wintypes.BOOL),
        ]

    session = wintypes.DWORD()
    key = ctypes.create_unicode_buffer(CCH_RM_SESSION_KEY + 1)
    if rstrtmgr.RmStartSession(ctypes.byref(session), 0, key) != 0:
        return set()
    try:
        files = (ctypes.c_wchar_p * 1)(os.path.abspath(path))
        if rstrtmgr.RmRegisterResources(session, 1, files, 0, None, 0, None) != 0:
            return set()
        needed = wintypes.UINT(0)
        count = wintypes.UINT(0)
        reason = wintypes.DWORD()
        rc = rstrtmgr.RmGetList(session, ctypes.byref(needed), ctypes.byref(count), None, ctypes.byref(reason))
        if rc != ERROR_MORE_DATA and rc != 0:
            return set()
        if needed.value == 0:
            return set()
        info = (RM_PROCESS_INFO * needed.value)()
        count = wintypes.UINT(needed.value)
        rc = rstrtmgr.RmGetList(session, ctypes.byref(needed), ctypes.byref(count), info, ctypes.byref(reason))
        if rc != 0:
            return set()
        return {int(info[i].Process.dwProcessId) for i in range(count.value) if info[i].Process.dwProcessId}
    finally:
        rstrtmgr.RmEndSession(session)


def pids_using_account(storage: str) -> set[int]:
    """PIDs that have this account's message db open. Empty if none can be seen."""
    paths = []
    msgdir = os.path.join(storage, "message")
    if os.path.isdir(msgdir):
        for name in os.listdir(msgdir):
            if name.startswith("message_") and name.endswith(".db"):
                paths.append(os.path.join(msgdir, name))
                wal = os.path.join(msgdir, name + "-wal")
                if os.path.isfile(wal):
                    paths.append(wal)
    pids = set()
    for path in paths:
        pids.update(_pids_locking(path))
    return pids


def _load_decrypt_all():
    _ensure_import_paths()
    return importlib.import_module("decrypt_all")


def _account_dst_root(src_root: str) -> str:
    account = os.path.basename(os.path.dirname(src_root))
    return os.path.join(DECRYPT_DIR, account, "db_storage")


_KEY_ACCOUNT_CACHE = None  # (key_fingerprint, root, matched_storage)


def _message_dbs(storage: str) -> list[str]:
    msgdir = os.path.join(storage, "message")
    if not os.path.isdir(msgdir):
        return []
    out = []
    for name in os.listdir(msgdir):
        if name.startswith("message_") and name.endswith(".db"):
            mid = name[len("message_"):-len(".db")]
            if mid.isdigit():
                out.append(os.path.join(msgdir, name))
    return sorted(out)


def _raw_key_matches_db(decrypt_all, raw: bytes, src: str) -> bool:
    """True if raw key authenticates page 1 of this SQLCipher db. Does not write plaintext."""
    import hashlib
    import hmac
    import struct

    try:
        data = decrypt_all.read_snapshot(src)
    except Exception:
        return False
    page = getattr(decrypt_all, "PAGE", 4096)
    salt_sz = getattr(decrypt_all, "SALT_SZ", 16)
    if len(data) < page:
        return False
    salt = data[:salt_sz]
    enc = hashlib.pbkdf2_hmac("sha512", raw, salt, 256000, 32)
    mac_salt = bytes(value ^ 0x3A for value in salt)
    mac_key = hashlib.pbkdf2_hmac("sha512", enc, mac_salt, 2, 32)
    first = data[:page]
    expected = hmac.new(
        mac_key,
        first[salt_sz:page - 64] + struct.pack("<I", 1),
        hashlib.sha512,
    ).digest()
    return hmac.compare_digest(expected, first[page - 64:page])


def find_src_root():
    """Pick the account db_storage that the saved raw key can open.

    Do not choose by folder modification time. The key is per account (and per device).
    """
    global _KEY_ACCOUNT_CACHE
    decrypt_all = _load_decrypt_all()
    roots = decrypt_all.find_storage_roots()
    if not roots:
        raise FileNotFoundError(
            "no encrypted db_storage found; set [wechat] data_root or WECHAT_DATA_ROOT"
        )
    raw = load_raw_key()
    fingerprint = __import__("hashlib").sha256(raw).hexdigest()
    if _KEY_ACCOUNT_CACHE:
        cached_fp, cached_roots, cached_storage = _KEY_ACCOUNT_CACHE
        if cached_fp == fingerprint and cached_roots == tuple(sorted(roots)) and os.path.isdir(cached_storage):
            return cached_storage

    matched = []
    for storage in roots:
        for db in _message_dbs(storage):
            if _raw_key_matches_db(decrypt_all, raw, db):
                matched.append(storage)
                break
    if not matched:
        raise FileNotFoundError("saved raw key did not open any account message db")
    if len(matched) > 1:
        names = ", ".join(os.path.basename(os.path.dirname(s)) for s in matched)
        raise RuntimeError("saved raw key opened more than one account: " + names)
    chosen = matched[0]
    _KEY_ACCOUNT_CACHE = (fingerprint, tuple(sorted(roots)), chosen)
    return chosen


def decrypt_rel_paths(rel_paths, raw: bytes | None = None) -> bool:
    """Decrypt relative db_storage paths. False => skip this round (busy/mismatch)."""
    if not rel_paths:
        return True
    decrypt_all = _load_decrypt_all()
    try:
        key = raw if raw is not None else load_raw_key()
    except Exception:
        raise
    try:
        src_root = find_src_root()
    except Exception:
        return False
    dst_root = _account_dst_root(src_root)
    unique = []
    for rel in rel_paths:
        rel = rel.replace("\\", "/").lstrip("/")
        if rel and rel not in unique:
            unique.append(rel)
    for rel in unique:
        src = os.path.join(src_root, rel.replace("/", os.sep))
        dst = os.path.join(dst_root, rel.replace("/", os.sep))
        if not os.path.isfile(src):
            return False
        try:
            ok = decrypt_all.decrypt_db(key, src, dst)
        except ValueError:
            return False
        except OSError:
            return False
        except Exception:
            return False
        if not ok:
            return False
    _reset_wd_caches()
    return True


def _reset_wd_caches():
    _ensure_import_paths()
    import db as wd_db

    wd_db.reset_caches()


def list_message_rel_paths() -> list[str]:
    src_root = find_src_root()
    import glob

    paths = sorted(glob.glob(os.path.join(src_root, "message", "message_[0-9].db")))
    return [os.path.relpath(p, src_root).replace("\\", "/") for p in paths]


def decrypt_contact_and_messages(raw: bytes | None = None) -> bool:
    rels = ["contact/contact.db"] + list_message_rel_paths()
    return decrypt_rel_paths(rels, raw=raw)


def _table_name_for_wxid(wxid: str) -> str:
    return "Msg_" + hashlib.md5(wxid.encode("utf-8")).hexdigest()


def _plaintext_db_path(rel: str) -> str:
    src_root = find_src_root()
    dst_root = _account_dst_root(src_root)
    return os.path.join(dst_root, rel.replace("/", os.sep))


def locate_table_db(table: str) -> str | None:
    """Return message/message_N.db relative path that contains table, or None."""
    for rel in list_message_rel_paths():
        path = _plaintext_db_path(rel)
        if not os.path.isfile(path):
            continue
        try:
            uri = Path(path).resolve().as_uri() + "?mode=ro"
            con = sqlite3.connect(uri, uri=True)
            try:
                con.execute("PRAGMA query_only = ON;")
                row = con.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name=? LIMIT 1;",
                    (table,),
                ).fetchone()
            finally:
                con.close()
        except Exception:
            continue
        if row:
            return rel
    return None


def parse_bindings(raw_items) -> dict[str, str]:
    """Map window title -> wxid from [binding] section items."""
    out = {}
    if not raw_items:
        return out
    for key, value in raw_items:
        title = (key or "").strip()
        wxid = (value or "").strip()
        if title and wxid:
            out[title] = wxid
    return out


def resolve_session(title: str, binding: dict[str, str]):
    """Resolve a session window title to wxid/table/db.

    Returns dict:
      ok=True, wxid, table, db_rel
      ok=False, reason='ambiguous'|'not_found'|'no_table', candidates=[...]
    """
    _ensure_import_paths()
    import contacts
    import db as wd_db

    title = (title or "").strip()
    if not title:
        return {"ok": False, "reason": "empty", "candidates": []}

    if title in binding:
        wxid = binding[title]
        table = _table_name_for_wxid(wxid)
        db_rel = locate_table_db(table)
        if not db_rel:
            return {
                "ok": False,
                "reason": "no_table",
                "wxid": wxid,
                "table": table,
                "candidates": [],
            }
        return {"ok": True, "wxid": wxid, "table": table, "db_rel": db_rel}

    name2id = wd_db.get_name2id()
    matches = contacts.find_contact(title, name2id)
    if not matches:
        # Also try exact display via remark/nick already covered; fallback exact wxid table
        table = _table_name_for_wxid(title)
        if table in name2id:
            matches = [(table, name2id[table], title)]
    if not matches:
        return {"ok": False, "reason": "not_found", "candidates": []}
    if len(matches) > 1:
        cands = []
        for table, wxid, display in matches:
            cands.append({"table": table, "wxid": wxid, "display": display})
        return {"ok": False, "reason": "ambiguous", "candidates": cands}

    table, wxid, display = matches[0]
    db_rel = locate_table_db(table)
    if not db_rel:
        return {
            "ok": False,
            "reason": "no_table",
            "wxid": wxid,
            "table": table,
            "display": display,
            "candidates": [],
        }
    return {
        "ok": True,
        "wxid": wxid,
        "table": table,
        "db_rel": db_rel,
        "display": display,
    }


def load_state() -> dict:
    try:
        with open(STATE_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            return data
    except Exception:
        pass
    return {"sessions": {}}


def save_state(state: dict):
    os.makedirs(PRIVATE_DIR, exist_ok=True)
    tmp = STATE_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(state, f, ensure_ascii=False, indent=2)
    os.replace(tmp, STATE_PATH)


def _max_local_id(db_path: str, table: str) -> int:
    uri = Path(db_path).resolve().as_uri() + "?mode=ro"
    con = sqlite3.connect(uri, uri=True)
    try:
        con.execute("PRAGMA query_only = ON;")
        row = con.execute(f"SELECT MAX(local_id) FROM [{table}];").fetchone()
        if not row or row[0] is None:
            return 0
        return int(row[0])
    finally:
        con.close()


def _fetch_rows_after(db_path: str, table: str, after_id: int) -> list[dict]:
    uri = Path(db_path).resolve().as_uri() + "?mode=ro"
    con = sqlite3.connect(uri, uri=True)
    con.row_factory = sqlite3.Row
    try:
        con.execute("PRAGMA query_only = ON;")
        cur = con.execute(
            f"SELECT local_id, create_time, local_type, real_sender_id, message_content, packed_info_data "
            f"FROM [{table}] WHERE local_id > ? ORDER BY local_id ASC;",
            (int(after_id),),
        )
        return [dict(r) for r in cur.fetchall()]
    finally:
        con.close()


def _media_kind_from_row(local_type, content) -> str | None:
    _ensure_import_paths()
    import message
    import appmsg

    ntype = message.normalize_type(str(local_type))
    if ntype == "3":
        return "图片"
    if ntype == "34":
        return "语音"
    if ntype == "43":
        return "视频"
    if ntype == "49":
        try:
            meta = appmsg.parse_app_message(content, raw_type=local_type)
        except Exception:
            meta = {}
        kind = (meta or {}).get("kind") or ""
        if kind == "file":
            return "文件"
        label = (meta or {}).get("label") or ""
        if "文件" in str(label):
            return "文件"
        # appmsg title may be empty on some payloads; XML title + type 6 still means file
        try:
            import re
            text = message.decode_message_content(content) if content is not None else ""
        except Exception:
            text = ""
        if re.search(r"<type>\s*6\s*</type>", text or "", flags=re.I):
            return "文件"
    return None


def decode_row(row: dict) -> dict:
    _ensure_import_paths()
    import message

    content = row.get("message_content")
    text = message.decode_message_content(content)
    local_type = row.get("local_type")
    ntype = message.normalize_type(str(local_type))
    type_label = message.MSG_TYPES.get(ntype, ntype)
    real_sender_id = row.get("real_sender_id")
    mine = message.is_my_message(real_sender_id)
    media = None if mine else _media_kind_from_row(local_type, content)
    return {
        "local_id": int(row.get("local_id") or 0),
        "create_time": row.get("create_time"),
        "local_type": local_type,
        "type_key": ntype,
        "type_label": type_label,
        "real_sender_id": real_sender_id,
        "is_mine": mine,
        "text": text,
        "media": media,
        "packed_info_data": row.get("packed_info_data"),
    }


def ensure_session_resolved(title: str, kind: str, binding: dict, state: dict, log=None):
    """Make sure session entry exists and is resolved. May decrypt contact+messages."""
    sessions = state.setdefault("sessions", {})
    entry = sessions.get(title) if isinstance(sessions.get(title), dict) else {}
    if entry.get("disabled"):
        return state, entry
    if entry.get("wxid") and entry.get("table") and entry.get("db_rel"):
        entry["kind"] = kind
        sessions[title] = entry
        state["sessions"] = sessions
        return state, entry

    if log:
        log("resolving session %s" % title)
    if not decrypt_contact_and_messages():
        if log:
            log("decrypt skip while resolving %s" % title)
        return state, entry

    result = resolve_session(title, binding)
    if not result.get("ok"):
        reason = result.get("reason")
        entry = {
            "kind": kind,
            "disabled": True,
            "reason": reason,
            "candidates": result.get("candidates") or [],
            "wxid": result.get("wxid"),
            "table": result.get("table"),
            "ready": False,
            "max_local_id": int(entry.get("max_local_id") or 0),
        }
        sessions[title] = entry
        state["sessions"] = sessions
        if log:
            if reason == "ambiguous":
                cands = ", ".join(
                    "%s(%s)" % (c.get("display"), c.get("wxid"))
                    for c in entry["candidates"]
                )
                log("session %s ambiguous, not watching; candidates=%s" % (title, cands))
            else:
                log("session %s resolve failed reason=%s" % (title, reason))
        return state, entry

    entry = {
        "kind": kind,
        "disabled": False,
        "wxid": result["wxid"],
        "table": result["table"],
        "db_rel": result["db_rel"],
        "display": result.get("display") or title,
        "ready": bool(entry.get("ready")),
        "max_local_id": int(entry.get("max_local_id") or 0),
    }
    sessions[title] = entry
    state["sessions"] = sessions
    if log:
        log(
            "session %s resolved wxid=%s table=%s db=%s"
            % (title, entry["wxid"], entry["table"], entry["db_rel"])
        )
    return state, entry


def poll_session(title: str, entry: dict, log=None):
    """Decrypt this session's message db and return new decoded messages.

    Returns (messages, entry, skipped)
      skipped=True => decrypt failed; caller must NOT move watermark / ready.
      On first successful read, sets ready and max_local_id, messages=[].
    """
    if not entry or entry.get("disabled"):
        return [], entry, False
    db_rel = entry.get("db_rel")
    table = entry.get("table")
    if not db_rel or not table:
        return [], entry, True

    if not decrypt_rel_paths([db_rel]):
        if log:
            log("decrypt skip %s db=%s" % (title, db_rel))
        return [], entry, True

    db_path = _plaintext_db_path(db_rel)
    if not os.path.isfile(db_path):
        return [], entry, True

    try:
        current_max = _max_local_id(db_path, table)
    except Exception as exc:
        if log:
            log("read max local_id fail %s: %s" % (title, exc))
        return [], entry, True

    if not entry.get("ready"):
        entry = dict(entry)
        entry["ready"] = True
        entry["max_local_id"] = int(current_max)
        entry["primed_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
        if log:
            log(
                "primed %s kind=%s max_local_id=%s"
                % (title, entry.get("kind"), entry["max_local_id"])
            )
        return [], entry, False

    after_id = int(entry.get("max_local_id") or 0)
    try:
        rows = _fetch_rows_after(db_path, table, after_id)
    except Exception as exc:
        if log:
            log("fetch fail %s: %s" % (title, exc))
        return [], entry, True

    messages = []
    max_seen = after_id
    for row in rows:
        decoded = decode_row(row)
        lid = decoded["local_id"]
        if lid > max_seen:
            max_seen = lid
        if decoded["is_mine"]:
            continue
        messages.append(decoded)

    entry = dict(entry)
    entry["max_local_id"] = int(max_seen)
    entry["last_poll_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
    return messages, entry, False
