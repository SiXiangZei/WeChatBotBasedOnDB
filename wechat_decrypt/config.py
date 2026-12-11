"""WeChat MCP Server — configuration and platform detection."""
import os
import platform
import shutil

SKILL_DIR = os.path.dirname(os.path.abspath(__file__))
# StudyProject root is the parent of wechat_decrypt/.
PROJECT_ROOT = os.path.dirname(SKILL_DIR)
PRIVATE_DIR = os.path.join(PROJECT_ROOT, "private")

CONTACTS_FILE = os.path.join(SKILL_DIR, "contacts.json")

IS_MACOS = platform.system() == "Darwin"
IS_WINDOWS = platform.system() == "Windows"

if IS_MACOS:
    DB_BACKEND = "sqlcipher"
    SQLCIPHER_PATH = (
        os.environ.get("WECHAT_SQLCIPHER_PATH")
        or shutil.which("sqlcipher")
        or "/opt/homebrew/bin/sqlcipher"
    )
    KEY_FILE = os.path.join(PRIVATE_DIR, "key.txt")
    WECHAT_DATA_GLOB = os.path.expanduser(
        "~/Library/Containers/com.tencent.xinWeChat/Data/Documents/"
        "xwechat_files/*/db_storage"
    )
    DECRYPTED_DIR = os.path.join(PRIVATE_DIR, "decrypted")
elif IS_WINDOWS:
    DB_BACKEND = "sqlite3"
    # Runtime artifacts live under StudyProject/private/.
    DECRYPTED_DIR = os.path.join(PRIVATE_DIR, "decrypted")
    KEY_FILE = os.path.join(PRIVATE_DIR, "key_windows.txt")
    # Original encrypted store (source for decrypt only).
    WECHAT_DATA_GLOB = os.path.expanduser(
        "~/Documents/xwechat_files/*/db_storage"
    )
    if os.environ.get("WECHAT_DATA_ROOT"):
        root = os.path.expandvars(os.path.expanduser(os.environ["WECHAT_DATA_ROOT"]))
        WECHAT_DATA_GLOB = os.path.join(root, "*", "db_storage")
else:
    raise RuntimeError(f"Unsupported platform: {platform.system()}")
