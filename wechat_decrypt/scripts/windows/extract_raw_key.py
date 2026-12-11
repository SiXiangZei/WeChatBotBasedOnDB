#!/usr/bin/env python3
"""Self-contained Windows WeChat 4.x raw-key extractor (the single distributable unit).

Auto-locates all sha512_block entries inside Weixin.dll (no hard-coded address), race-attaches a
freshly-restarted WeChat, and reads the raw key out of the PBKDF2 HMAC ipad block the moment
SQLCipher derives the db key. Verifies each candidate against every account's
message_0.db, as raw key (PBKDF2->AES page1) or K1.

WHY this works: raw key/K1 are protected in memory (AES-NI round keys / wiped after use / secure heap),
but the HMAC ipad block is the plaintext `key XOR 0x36` at construction time — bypassing all protection.

REQUIREMENTS: pip install frida pycryptodome ; WeChat logged in ; run, then USER restarts WeChat
(SSH/session-0/schtasks-started WeChat is a hollow shell that never opens dbs — must be desktop-launched).

Usage: python extract_raw_key.py [seconds]   -> writes key_windows.txt on success.
"""
import argparse
import csv
import glob
import hashlib
import io
import os
import re
import subprocess
import sys
import time

SKILL_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
KEY_FILE = os.path.join(SKILL_DIR, "key_windows.txt")
PRIVATE_KEY_FILE = os.path.join(os.path.dirname(SKILL_DIR), "private", "key_windows.txt")

JS = r"""
function scanRanges(m, protection, pattern) {
  var hits = [];
  m.enumerateRanges(protection).forEach(function(range) {
    try {
      Memory.scanSync(range.base, range.size, pattern).forEach(function(hit) {
        hits.push({address: hit.address, range: range});
      });
    } catch (e) {
      send("WARN: scan skipped range @ " + range.base + ": " + e.message);
    }
  });
  return hits;
}

function findEntry(lea, rangeBase) {
  for (var b = 0; b < 8192; b++) {
    var a = lea.sub(b);
    if (a.compare(rangeBase) <= 0) break;
    try {
      if (a.sub(1).readU8() === 0xCC) return a;
    } catch (e) {
      send("WARN: entry inspection failed near " + lea + ": " + e.message);
      break;
    }
  }
  return null;
}

// At an x64 SHA-512 entry, rdx is the input block: key XOR 0x36 || 0x36*96.
function checkPad(p, pad) {
  try { var b = new Uint8Array(p.readByteArray(128)); for (var j=32;j<128;j++) if (b[j]!==pad) return null;
    var s=""; for (var k=0;k<32;k++) s+=('0'+(b[k]^pad).toString(16)).slice(-2); return s; } catch(e){ return null; }
}
var seen = Object.create(null);

function installHooks(m) {
  var kh = scanRanges(m, "r--", "22 ae 28 d7 98 2f 8a 42");
  if (!kh.length) throw new Error("SHA512 K-table not found");
  var tables = Object.create(null);
  kh.forEach(function(hit) { tables[hit.address.toString()] = true; });
  send("SHA-512 K-tables found: " + Object.keys(tables).length);

  // Mask REX.R and ModRM.reg to cover all 16 RIP-relative LEA encodings in one pass.
  var leas = scanRanges(m, "r-x", "48 8d 05 : fb ff c7");
  var entries = Object.create(null);
  var matchingXrefs = 0;
  leas.forEach(function(hit) {
    try {
      if (hit.address.add(7).compare(hit.range.base.add(hit.range.size)) > 0) return;
      var target = hit.address.add(7).add(hit.address.add(3).readS32());
      if (!tables[target.toString()]) return;
      matchingXrefs++;
      var entry = findEntry(hit.address, hit.range.base);
      if (entry) entries[entry.toString()] = entry;
      else send("WARN: entry not found for xref @ " + hit.address);
    } catch (e) {
      send("WARN: xref skipped @ " + hit.address + ": " + e.message);
    }
  });
  send("SHA-512 K-table xrefs found: " + matchingXrefs);
  if (!Object.keys(entries).length) throw new Error("SHA512 entries not found from K-table xrefs");

  var attached = 0;
  Object.keys(entries).forEach(function(address) {
    var entry = entries[address];
    try {
      Interceptor.attach(entry, {onEnter: function() {
        var ip = checkPad(this.context.rdx, 0x36);
        if (ip && !seen[ip]) { seen[ip] = true; send("KEY:" + ip); }
      }});
      attached++;
      send("sha512 entry @ " + entry + " (rva " + entry.sub(m.base) + ")");
    } catch (e) {
      send("WARN: hook failed @ " + entry + ": " + e.message);
    }
  });
  if (!attached) throw new Error("no SHA512 entries could be hooked");
  send("hooked " + attached + " SHA-512 entries; waiting for startup PBKDF2 (raw key)...");
}

var installed = false;
send("waiting for Weixin.dll...");
var moduleObserver = Process.attachModuleObserver({onAdded: function(m) {
  if (installed || m.name.toLowerCase() !== "weixin.dll") return;
  installed = true;
  try { installHooks(m); }
  catch (e) { send("ERR: " + e.message); }
}});
"""


def parse_main_pid(output):
    candidates = []
    for row in csv.reader(io.StringIO(output)):
        if len(row) < 5 or row[0].casefold() != "weixin.exe":
            continue
        memory = re.sub(r"[^0-9]", "", row[4])
        if not row[1].isdigit() or not memory:
            continue
        pid, memory_kib = int(row[1]), int(memory)
        if pid > 0 and memory_kib > 20 * 1024:
            candidates.append((memory_kib, pid))
    return max(candidates)[1] if candidates else None


def main_pid(timeout=2):
    result = subprocess.run(
        ["tasklist", "/FI", "IMAGENAME eq Weixin.exe", "/FO", "CSV", "/NH"],
        capture_output=True, text=True, errors="replace", check=True, timeout=timeout,
    )
    return parse_main_pid(result.stdout)


def wait_for_process(seconds, *, stopped=False):
    deadline = time.monotonic() + seconds
    while (remaining := deadline - time.monotonic()) > 0:
        try:
            pid = main_pid(timeout=min(2, remaining))
        except subprocess.TimeoutExpired:
            continue
        if (pid is None) == stopped:
            return pid
        time.sleep(min(0.04, max(0, deadline - time.monotonic())))
    raise TimeoutError("WeChat did not exit" if stopped else "WeChat did not start")


def hdr_ok(pt):
    return len(pt) >= 8 and pt[0] == 0x10 and pt[1] == 0x00 and pt[4] == 0x50 and pt[5] == 0x40 and pt[7] == 0x20


def verify_candidate(key, page1):
    from Crypto.Cipher import AES

    salt, iv, ct = page1[:16], page1[4016:4032], page1[16:32]
    derived = hashlib.pbkdf2_hmac("sha512", key, salt, 256000, 32)
    if hdr_ok(AES.new(derived, AES.MODE_CBC, iv).decrypt(ct)):
        return "raw"
    if hdr_ok(AES.new(key, AES.MODE_CBC, iv).decrypt(ct)):
        return "k1"
    return None


def _copy_key_file(source_path, dest_path):
    """Copy key bytes to dest_path. The source file stays."""
    os.makedirs(os.path.dirname(dest_path), exist_ok=True)
    with open(source_path, "rb") as source:
        data = source.read()
    tmp = dest_path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as target:
            target.write(data)
        os.replace(tmp, dest_path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    try:
        os.chmod(dest_path, 0o600)
    except OSError:
        pass


def publish_private_copy(source_path):
    """Copy the saved key to private/key_windows.txt. The source file stays."""
    _copy_key_file(source_path, PRIVATE_KEY_FILE)


def publish_account_key(account, source_path):
    """Keep one key file per account directory. Other accounts are left in place."""
    name = os.path.basename(account or "")
    if not name or name in {".", ".."} or any(sep in name for sep in ("/", "\\")):
        raise ValueError("refusing to store a key under an unsafe account name")
    dest = os.path.join(os.path.dirname(SKILL_DIR), "private", "keys", name, "key_windows.txt")
    _copy_key_file(source_path, dest)
    return dest


def account_name(db_path):
    """wxid directory that owns db_storage/message/message_0.db."""
    return os.path.basename(os.path.dirname(os.path.dirname(os.path.dirname(db_path))))


def load_account_pages(paths):
    """Read each account's first page. Incomplete files are skipped."""
    pages = []
    for path in sorted(paths):
        name = account_name(path)
        with open(path, "rb") as source:
            page = source.read(4096)
        if len(page) != 4096:
            print("WARN: skip incomplete first page for %s" % name)
            continue
        pages.append((name, page))
    if not pages:
        raise ValueError("no complete message_0.db first page")
    return pages


class KeyCapture:
    def __init__(self, pages):
        if isinstance(pages, (bytes, bytearray)):
            pages = [("account", bytes(pages))]
        self.pages = [(name, bytes(page)) for name, page in pages]
        self.seen = set()
        self.raw_key = None
        self.matched_account = None
        self.rejected = 0
        self.error = False

    def on_message(self, message, data):
        if message.get("type") == "error":
            self.error = True
            print("ERR: Frida script failed: " + message.get("description", "unknown error"))
            return
        if message.get("type") != "send":
            return
        payload = message.get("payload", "")
        if not isinstance(payload, str):
            return
        if not payload.startswith("KEY:"):
            self.error |= payload.startswith("ERR:")
            print(payload)
            return
        candidate = payload[4:].lower()
        if not re.fullmatch(r"[0-9a-f]{64}", candidate) or candidate in self.seen:
            return
        self.seen.add(candidate)
        key = bytes.fromhex(candidate)
        raw_hit = None
        k1_hits = []
        for name, page in self.pages:
            kind = verify_candidate(key, page)
            if kind == "raw":
                raw_hit = name
                break
            if kind == "k1":
                k1_hits.append(name)
        if raw_hit:
            self.raw_key = candidate
            self.matched_account = raw_hit
            print("\n*** RAW KEY captured and verified against %s ***" % raw_hit)
        elif k1_hits:
            print("*** K1 candidate verified (this db only): %s ***" % ", ".join(k1_hits))
        else:
            self.rejected += 1
            print("candidate rejected by %d accounts" % len(self.pages))


def capture_key(device, pid, pages, seconds):
    capture = KeyCapture(pages)
    session = device.attach(pid)
    try:
        script = session.create_script(JS)
        script.on("message", capture.on_message)
        script.load()
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline and not capture.raw_key and not capture.error:
            time.sleep(0.1)
    finally:
        try:
            session.detach()
        except Exception:
            pass
    if not capture.raw_key and not capture.error:
        print(
            "ERR: raw key not captured; candidates=%d rejected=%d accounts=%d; "
            "check the entry logs, WeChat build, and desktop restart timing"
            % (len(capture.seen), capture.rejected, len(capture.pages))
        )
    return capture


def apply_project_data_root():
    """Fill WECHAT_DATA_ROOT from the project config.ini when the env var is absent.

    An already-set WECHAT_DATA_ROOT wins. The rest of this script keeps reading
    that variable, so the lookup code itself stays unchanged.
    """
    if os.environ.get("WECHAT_DATA_ROOT"):
        return
    ini = os.path.join(os.path.dirname(SKILL_DIR), "config.ini")
    if not os.path.isfile(ini):
        return
    import configparser
    cp = configparser.ConfigParser(interpolation=None)
    try:
        cp.read(ini, encoding="utf-8")
    except Exception:
        return
    if not cp.has_section("wechat"):
        return
    root = cp.get("wechat", "data_root", fallback="").strip()
    if not root:
        return
    root = os.path.expandvars(os.path.expanduser(root))
    os.environ["WECHAT_DATA_ROOT"] = root
    print("data root from config.ini: %s" % root)


def find_message_dbs():
    apply_project_data_root()
    root = os.environ.get('WECHAT_DATA_ROOT')
    if root:
        root = os.path.expandvars(os.path.expanduser(root))
        paths = glob.glob(os.path.join(root, '*', 'db_storage', 'message', 'message_0.db'))
    else:
        paths = glob.glob(r"C:\Users\*\Documents\xwechat_files\*\db_storage\message\message_0.db")
    return sorted(paths)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("seconds", nargs="?", type=int, default=90)
    args = parser.parse_args(argv)
    if args.seconds <= 0:
        parser.error("seconds must be positive")
    if os.name != "nt":
        print("ERR: this extractor requires Windows")
        return 1
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(line_buffering=True)

    try:
        import frida
        from Crypto.Cipher import AES  # Check dependencies before closing WeChat.

        db_paths = find_message_dbs()
        if not db_paths:
            raise FileNotFoundError("message_0.db not found")
        pages = load_account_pages(db_paths)
        print("verifying against %d account(s):" % len(pages))
        for name, _page in pages:
            print("  %s" % name)

        device = frida.get_local_device()
        subprocess.run(["taskkill", "/F", "/IM", "Weixin.exe"], capture_output=True, timeout=10)
        wait_for_process(10, stopped=True)
        print(">>> Now RESTART WeChat from the desktop (double-click). Race-attaching... <<<")
        pid = wait_for_process(args.seconds)
        print("attached pid:", pid)
        capture = capture_key(device, pid, pages, args.seconds)
        if not capture.raw_key:
            return 1

        fd = os.open(KEY_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="ascii") as target:
            target.write(capture.raw_key + "\n")
        try:
            os.chmod(KEY_FILE, 0o600)
        except OSError:
            pass
        publish_private_copy(KEY_FILE)
        account_key = publish_account_key(capture.matched_account, KEY_FILE)
    except Exception as exc:
        print(f"ERR: {exc}")
        return 1
    print(f"\nDONE. verified key for {capture.matched_account} saved to {KEY_FILE}")
    print(f"copied to {PRIVATE_KEY_FILE}")
    print(f"account key kept at {account_key}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
