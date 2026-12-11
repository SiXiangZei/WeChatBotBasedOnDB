# -*- coding: utf-8 -*-
"""一对一媒体整理：把本地图片/文件整理成大模型能收的文字和图片。

不打印密钥。群聊不要调用这里的拼接逻辑。
"""
from __future__ import annotations

import base64
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from Crypto.Cipher import AES

BOT_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(BOT_DIR)
WD_COMMON = os.path.join(ROOT, "wechat_decrypt", "scripts", "common")

V2_SIG = bytes.fromhex("070856320807")
IMAGE_MIME = {
    "jpeg": "image/jpeg",
    "jpg": "image/jpeg",
    "png": "image/png",
    "gif": "image/gif",
    "webp": "image/webp",
}
ARCHIVE_EXTS = {".zip", ".rar", ".7z", ".tar", ".gz", ".tgz", ".bz2"}
OFFICE_EXTS = {".xlsx", ".xlsm", ".xls", ".docx", ".pdf"}
MAX_IMAGE_BYTES = 15 * 1024 * 1024
MAX_IMAGES = 5
MAX_TEXT_CHARS = 12000


@dataclass
class PreparedMedia:
    status: str  # ok | unsupported | failed
    text: str = ""
    images: list = field(default_factory=list)  # [{data, mimeType}]
    detail: str = ""


def clean_account_wxid(account_name: str) -> str:
    name = (account_name or "").strip()
    m = re.match(r"^(wxid_[0-9a-z]+)_[0-9a-f]+$", name, re.I)
    if m:
        return m.group(1)
    return name


def resolve_account_dir(data_root: str | None) -> str | None:
    """Account folder whose message db opens with the saved raw key."""
    root = (data_root or "").strip()
    if root:
        os.environ["WECHAT_DATA_ROOT"] = root
    try:
        import watch_db
        storage = watch_db.find_src_root()
    except Exception:
        return None
    if not storage:
        return None
    return os.path.dirname(storage)


def session_hash_from_table(table: str | None) -> str | None:
    if not table:
        return None
    m = re.match(r"^Msg_([0-9a-f]{32})$", table, re.I)
    return m.group(1).lower() if m else None


def _ym_from_ts(create_time) -> str | None:
    try:
        ts = int(create_time)
        return datetime.fromtimestamp(ts).strftime("%Y-%m")
    except Exception:
        return None


def _extract_resource_id(packed) -> str | None:
    if packed is None:
        return None
    if isinstance(packed, memoryview):
        packed = packed.tobytes()
    if isinstance(packed, str):
        raw = packed.encode("latin1", errors="ignore")
    else:
        raw = bytes(packed)
    # Prefer 32 ascii hex inside protobuf payload.
    m = re.search(rb"[0-9a-fA-F]{32}", raw)
    if m:
        return m.group(0).decode("ascii").lower()
    return None


def _extract_file_name(packed, xml_text: str) -> str | None:
    # Prefer XML title; packed_info often also embeds the basename as ASCII bytes.
    text = xml_text or ""
    m = re.search(r"<title[^>]*>(?:<!\[CDATA\[)?(.*?)(?:\]\]>)?</title>", text, flags=re.I | re.S)
    if m:
        title = re.sub(r"<[^>]+>", "", m.group(1)).strip()
        title = os.path.basename(title)
        if title:
            return title
    if packed is not None:
        if isinstance(packed, memoryview):
            packed = packed.tobytes()
        raw = packed if isinstance(packed, (bytes, bytearray)) else str(packed).encode("utf-8", "ignore")
        for m in re.finditer(rb"[A-Za-z0-9_\-\(\)\[\]\.]{1,180}\.[A-Za-z0-9]{1,12}", raw):
            try:
                name = m.group(0).decode("ascii")
            except Exception:
                continue
            base = os.path.basename(name.strip())
            if base and base not in {".", ".."} and "." in base:
                return base
    return None

def _kvcomm_dirs() -> list[str]:
    base = os.path.expandvars(r"%APPDATA%\Tencent\xwechat")
    return [
        os.path.join(base, "net", "kvcomm"),
        os.path.join(base, "net_1", "kvcomm"),
    ]


def _image_codes_from_kvcomm() -> list[int]:
    codes: list[int] = []
    seen = set()
    for d in _kvcomm_dirs():
        if not os.path.isdir(d):
            continue
        try:
            names = os.listdir(d)
        except OSError:
            continue
        for name in names:
            m = re.match(r"^key_(\d+)_", name)
            if not m:
                continue
            code = int(m.group(1))
            if code == 0 or code in seen:
                continue
            seen.add(code)
            codes.append(code)
    return codes


def _derive_image_keys(code: int, cleaned_wxid: str):
    xor_key = code & 0xFF
    aes_key = hashlib.md5((str(code) + cleaned_wxid).encode("utf-8")).hexdigest()[:16].encode("ascii")
    return xor_key, aes_key


def _pkcs7_unpad(data: bytes, plain_size: int) -> bytes:
    if not data or plain_size < 0 or plain_size > len(data):
        raise ValueError("bad_pad")
    pad = data[-1]
    if pad < 1 or pad > 16 or data[-pad:] != bytes((pad,)) * pad:
        raise ValueError("bad_pad")
    plain = data[:-pad]
    if len(plain) != plain_size:
        raise ValueError("bad_pad")
    return plain


def decrypt_v2_dat(data: bytes, xor_key: int, aes_key: bytes) -> bytes:
    """Decrypt a WeChat V2 .dat. aes_size is the plaintext length, not the ciphertext length."""
    if len(data) < 15 or data[:6] != V2_SIG:
        raise ValueError("not_v2")
    aes_size = int.from_bytes(data[6:10], "little")
    xor_size = int.from_bytes(data[10:14], "little")
    body = data[15:]
    if aes_size < 0 or xor_size < 0:
        raise ValueError("bad_v2")
    if aes_size == 0:
        plain_aes = b""
        rest = body
    else:
        # PKCS7 always adds a block when the plaintext is an exact multiple of 16.
        cipher_len = (aes_size // 16 + 1) * 16
        if cipher_len > len(body):
            raise ValueError("bad_v2")
        plain_aes = _pkcs7_unpad(
            AES.new(aes_key, AES.MODE_ECB).decrypt(body[:cipher_len]),
            aes_size,
        )
        rest = body[cipher_len:]
    if xor_size > len(rest):
        raise ValueError("bad_v2")
    if xor_size:
        mid = rest[:-xor_size]
        tail = bytes(b ^ (xor_key & 0xFF) for b in rest[-xor_size:])
        return plain_aes + mid + tail
    return plain_aes + rest


def _image_kind(data: bytes) -> str | None:
    if data.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return "gif"
    if data.startswith(b"RIFF") and data[8:12] == b"WEBP":
        return "webp"
    if data.startswith(b"wxgf"):
        return "wxgf"
    return None


def _try_decrypt_v2(path: str, cleaned_wxid: str) -> tuple[bytes | None, str | None]:
    try:
        data = Path(path).read_bytes()
    except OSError:
        return None, None
    if data[:6] != V2_SIG:
        kind = _image_kind(data)
        return (data, kind) if kind and kind != "wxgf" else (data, kind)
    last_wxgf = None
    for code in _image_codes_from_kvcomm():
        xor_key, aes_key = _derive_image_keys(code, cleaned_wxid)
        try:
            out = decrypt_v2_dat(data, xor_key, aes_key)
        except Exception:
            continue
        kind = _image_kind(out)
        if kind == "wxgf":
            last_wxgf = out
            continue
        if kind in IMAGE_MIME:
            return out, kind
    if last_wxgf is not None:
        return last_wxgf, "wxgf"
    return None, None


def _to_api_image(data: bytes, kind: str) -> dict | None:
    mime = IMAGE_MIME.get(kind)
    if not mime or not data:
        return None
    if len(data) > MAX_IMAGE_BYTES:
        return None
    return {"data": base64.b64encode(data).decode("ascii"), "mimeType": mime}


def _candidate_yms(create_time) -> list[str]:
    ym = _ym_from_ts(create_time)
    out = []
    if ym:
        out.append(ym)
    # also scan nearby existing months later
    return out


def _month_dirs(base: Path, create_time) -> list[str]:
    months = _candidate_yms(create_time)
    try:
        if base.is_dir():
            months.extend(sorted((p.name for p in base.iterdir() if p.is_dir()), reverse=True))
    except OSError:
        pass
    seen = set()
    out = []
    for ym in months:
        if not ym or ym in seen:
            continue
        seen.add(ym)
        out.append(ym)
    return out


def locate_original_image(account_dir: str, session_hash: str, resource_id: str, create_time) -> str | None:
    """Return the original image file for one message. Previews are not used."""
    if not account_dir or not session_hash or not resource_id:
        return None
    attach_base = Path(account_dir) / "msg" / "attach" / session_hash
    for ym in _month_dirs(attach_base, create_time):
        original = attach_base / ym / "Img" / f"{resource_id}.dat"
        if original.is_file():
            return str(original)
    return None


class _WxgfBits:
    def __init__(self, data: bytes):
        self.data = data
        self.bit = 40

    def read(self, count: int) -> int:
        value = 0
        for _ in range(count):
            index = self.bit // 8
            if index >= len(self.data):
                raise ValueError("wxgf")
            value = (value << 1) | ((self.data[index] >> (7 - self.bit % 8)) & 1)
            self.bit += 1
        return value


class _WxgfCursor:
    def __init__(self, data: bytes, at: int):
        self.data = data
        self.at = at

    def take(self, count: int) -> tuple[int, int]:
        end = self.at + count
        if count < 0 or end > len(self.data):
            raise ValueError("wxgf")
        start = self.at
        self.at = end
        return start, end

    def u8(self) -> int:
        start, _ = self.take(1)
        return self.data[start]

    def u16(self) -> int:
        start, end = self.take(2)
        return int.from_bytes(self.data[start:end], "big")

    def i32_len(self) -> int:
        start, end = self.take(4)
        value = int.from_bytes(self.data[start:end], "big", signed=True)
        if value < 0:
            raise ValueError("wxgf")
        return value

    def payload(self) -> tuple[int, int]:
        return self.take(self.i32_len())


def _wxgf_header(data: bytes) -> dict:
    length = data[4]
    if length < 15 or length >= len(data):
        raise ValueError("wxgf")
    bits = _WxgfBits(data[:length])
    version = bits.read(16)
    if version > 5:
        raise ValueError("wxgf")
    width = bits.read(16)
    height = bits.read(16)
    if not width or not height or width > 4096 or height > 4096:
        raise ValueError("wxgf")
    frame_count = bits.read(16) + 1
    if version == 0:
        progressive = False
    elif version == 1:
        progressive = True
    else:
        progressive = bits.read(8) >= 1
    bits.read(16)
    has_alpha = bits.read(1) == 1
    if has_alpha:
        bits.read(7)
    fixed_duration = bits.read(1) == 1
    if fixed_duration:
        bits.read(16)
    fixed_disposal = bits.read(1) == 1
    if fixed_disposal:
        bits.read(2)
    palette_len = (3 << bits.read(4)) if bits.read(1) == 1 else 0
    return {
        "version": version,
        "width": width,
        "height": height,
        "frame_count": frame_count,
        "progressive": progressive,
        "has_alpha": has_alpha,
        "fixed_duration": fixed_duration,
        "fixed_disposal": fixed_disposal,
        "palette_len": palette_len,
        "length": length,
    }


def _skip_wxgf_atoms(cursor: _WxgfCursor) -> bool:
    supported = True
    for _ in range(256):
        if cursor.at >= len(cursor.data):
            raise ValueError("wxgf")
        first = cursor.data[cursor.at]
        if first == 0:
            return supported
        cursor.take(1)
        ident = cursor.u16() if first == 0xFF else first
        if cursor.u8() > 5:
            raise ValueError("wxgf")
        tag = cursor.u8()
        if tag == 0:
            size = cursor.u16()
        elif tag == 1:
            size = cursor.i32_len()
        else:
            size = tag
        start, end = cursor.take(size)
        if ident in (2, 11):
            supported = False
        elif ident == 9 and end > start and cursor.data[start] != 0:
            supported = False
        elif ident == 7:
            raise ValueError("wxgf")
    raise ValueError("wxgf")


def _wxgf_frame(cursor: _WxgfCursor, header: dict) -> tuple[int, int]:
    if header["version"] >= 2:
        if cursor.u8() != 0 or cursor.u8() > 5 or cursor.u8() > 3:
            raise ValueError("wxgf")
        selector = cursor.u16()
        if selector == 0:
            cursor.take(4)
        elif selector == 1:
            cursor.take(8)
    if not header["fixed_duration"]:
        cursor.take(2)
    if not header["fixed_disposal"]:
        cursor.take(1)
    if header["has_alpha"]:
        cursor.payload()
    if header["version"] >= 2 and header["progressive"]:
        cursor.take(1)
    return cursor.payload()


def _start_code_length(data: bytes, pos: int) -> int:
    if data.startswith(b"\x00\x00\x00\x01", pos):
        return 4
    if data.startswith(b"\x00\x00\x01", pos):
        return 3
    return 0


def _hevc_still_ok(chunk: bytes) -> bool:
    pos = 0
    vps = sps = pps = picture = False
    count = 0
    while pos < len(chunk):
        code = _start_code_length(chunk, pos)
        if code == 0:
            return False
        payload = pos + code
        end = payload
        while end < len(chunk) and _start_code_length(chunk, end) == 0:
            end += 1
        nal = chunk[payload:end]
        if len(nal) < 2 or nal[0] & 0x80 or (nal[1] & 7) == 0:
            return False
        kind = (nal[0] >> 1) & 0x3F
        if kind > 40:
            return False
        if kind <= 31:
            picture = True
        elif kind == 32:
            vps = True
        elif kind == 33:
            sps = True
        elif kind == 34:
            pps = True
        count += 1
        if count > 2048:
            return False
        pos = end
    return vps and sps and pps and picture


def extract_wxgf_hevc(data: bytes) -> bytes | None:
    """Return the first frame's HEVC colour stream from a WXGF container."""
    if len(data) < 15 or not data.startswith(b"wxgf") or len(data) > 40 * 1024 * 1024:
        return None
    try:
        header = _wxgf_header(data)
        cursor = _WxgfCursor(data, header["length"])
        if header["version"] >= 2:
            if not _skip_wxgf_atoms(cursor):
                return None
        elif header["palette_len"]:
            cursor.take(header["palette_len"])
        start, end = _wxgf_frame(cursor, header)
        for _ in range(1, header["frame_count"]):
            _wxgf_frame(cursor, header)
    except (ValueError, IndexError):
        return None
    chunk = data[start:end]
    if not chunk or not _hevc_still_ok(chunk):
        return None
    return chunk


def _ffmpeg_from_registry() -> str | None:
    if sys.platform != "win32":
        return None
    try:
        import winreg
        entries = (
            (winreg.HKEY_CURRENT_USER, r"Environment"),
            (winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment"),
        )
        folders = []
        for root, name in entries:
            with winreg.OpenKey(root, name) as key:
                value, _ = winreg.QueryValueEx(key, "Path")
            folders.extend(part.strip().strip('"') for part in str(value).split(";"))
    except OSError:
        return None
    for folder in folders:
        folder = os.path.expandvars(folder)
        if not folder:
            continue
        candidate = os.path.join(folder, "ffmpeg.exe")
        if os.path.isfile(candidate):
            return candidate
    return None


def find_ffmpeg() -> str | None:
    env = (os.environ.get("FFMPEG_PATH") or "").strip().strip('"')
    if env and os.path.isfile(env):
        return env
    found = shutil.which("ffmpeg")
    if found:
        return found
    return _ffmpeg_from_registry()


def _jpeg_is_broken(program: str, path: str) -> bool:
    """True when a large share of the frame is decoder green or magenta fill."""
    flags = subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0
    width = 48
    try:
        proc = subprocess.run(
            [
                program, "-hide_banner", "-loglevel", "error", "-nostdin",
                "-i", path, "-vf", "scale=%d:%d" % (width, width),
                "-f", "rawvideo", "-pix_fmt", "rgb24", "pipe:1",
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=10,
            creationflags=flags,
        )
    except (OSError, subprocess.TimeoutExpired):
        return True
    raw = proc.stdout or b""
    count = width * width
    if proc.returncode != 0 or len(raw) != count * 3:
        return True
    bad = 0
    for i in range(count):
        red, green, blue = raw[i * 3:i * 3 + 3]
        magenta = min(red, blue) - green > 40
        green_fill = green - max(red, blue) > 25 and green > 80
        if magenta or green_fill:
            bad += 1
    return bad / count > 0.2


def wxgf_to_jpeg(data: bytes, ffmpeg: str | None = None) -> tuple[bytes | None, str]:
    hevc = extract_wxgf_hevc(data)
    if not hevc:
        return None, "wxgf_hevc_missing"
    program = ffmpeg or find_ffmpeg()
    if not program:
        return None, "wxgf_no_ffmpeg"
    try:
        with tempfile.TemporaryDirectory(prefix="wxgf-") as folder:
            src = os.path.join(folder, "frame.hevc")
            dst = os.path.join(folder, "out.jpg")
            with open(src, "wb") as handle:
                handle.write(hevc)
            flags = subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0
            proc = subprocess.run(
                [
                    program, "-hide_banner", "-loglevel", "error", "-nostdin", "-y",
                    "-f", "hevc", "-i", src,
                    "-frames:v", "1", "-q:v", "2", dst,
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                timeout=15,
                creationflags=flags,
            )
            if proc.returncode != 0 or not os.path.isfile(dst) or _jpeg_is_broken(program, dst):
                return None, "wxgf_decode_failed"
            jpeg = Path(dst).read_bytes()
    except (OSError, subprocess.TimeoutExpired):
        return None, "wxgf_decode_failed"
    if not jpeg.startswith(b"\xff\xd8\xff") or len(jpeg) > MAX_IMAGE_BYTES:
        return None, "wxgf_decode_failed"
    return jpeg, "ok"


def prepare_image(account_dir: str, session_hash: str, packed, create_time, cleaned_wxid: str) -> PreparedMedia:
    rid = _extract_resource_id(packed)
    if not rid:
        return PreparedMedia(status="failed", detail="image_resource_missing")
    path = locate_original_image(account_dir, session_hash, rid, create_time)
    if not path:
        return PreparedMedia(status="failed", detail="image_missing")
    data, kind = _try_decrypt_v2(path, cleaned_wxid)
    if not data or not kind:
        return PreparedMedia(status="failed", detail="image_decrypt_failed")
    if kind == "wxgf":
        jpeg, detail = wxgf_to_jpeg(data)
        if not jpeg:
            return PreparedMedia(status="failed", detail=detail)
        image = _to_api_image(jpeg, "jpeg")
        label = "wxgf"
    elif kind in IMAGE_MIME:
        image = _to_api_image(data, kind)
        label = "original"
    else:
        return PreparedMedia(status="failed", detail="image_unsupported")
    if not image:
        return PreparedMedia(status="failed", detail="image_too_large")
    return PreparedMedia(
        status="ok",
        text="[用户发来一张图片，见附件]",
        images=[image],
        detail="image_ok:" + label,
    )


def locate_file_path(account_dir: str, file_name: str, create_time) -> str | None:
    if not account_dir or not file_name:
        return None
    base = Path(account_dir) / "msg" / "file"
    if not base.is_dir():
        return None
    months = _candidate_yms(create_time)
    try:
        months.extend(sorted((p.name for p in base.iterdir() if p.is_dir()), reverse=True))
    except OSError:
        pass
    seen = set()
    for ym in months:
        if not ym or ym in seen:
            continue
        seen.add(ym)
        candidate = base / ym / file_name
        if candidate.is_file():
            return str(candidate)
    # recursive basename match as last resort
    target = file_name.lower()
    try:
        for root, _, files in os.walk(base):
            for f in files:
                if f.lower() == target:
                    return os.path.join(root, f)
    except OSError:
        pass
    return None


def _looks_like_text(data: bytes) -> bool:
    if not data:
        return False
    if b"\x00" in data[:4096]:
        return False
    sample = data[:8192]
    # high ratio of printable / whitespace
    printable = sum(1 for b in sample if b in (9, 10, 13) or 32 <= b <= 126 or b >= 0x80)
    return printable / max(len(sample), 1) >= 0.85


def _decode_text_bytes(data: bytes) -> str:
    for enc in ("utf-8", "utf-8-sig", "gb18030", "latin1"):
        try:
            return data.decode(enc)
        except Exception:
            continue
    return data.decode("utf-8", errors="replace")


def _is_archive(path: str, data: bytes | None = None) -> bool:
    ext = os.path.splitext(path)[1].lower()
    if ext in OFFICE_EXTS:
        return False
    if ext in ARCHIVE_EXTS:
        return True
    raw = data
    if raw is None:
        try:
            raw = Path(path).read_bytes()[:16]
        except OSError:
            return False
    if raw.startswith(b"Rar!"):
        return True
    if raw.startswith(b"PK\x03\x04") or raw.startswith(b"PK\x05\x06"):
        return True
    if raw.startswith(b"7z\xbc\xaf\x27\x1c"):
        return True
    return False


def _extract_office_text(path: str) -> str | None:
    if WD_COMMON not in sys.path:
        sys.path.insert(0, WD_COMMON)
    try:
        import read_doc
    except Exception:
        return None
    try:
        out = read_doc.read_file(path, limit=MAX_TEXT_CHARS)
    except Exception:
        return None
    if not isinstance(out, str):
        return None
    if out.startswith(getattr(read_doc, "VISUAL_MARK", "\U0001f5bc\ufe0fVISUAL")):
        return None
    if out.startswith("[") and ("不支持" in out or "解析失败" in out or "需 pip" in out or "无法解析" in out):
        # treat missing lib / encrypted as failed
        if "暂不支持" in out or "解析失败" in out or "加密" in out or "需 pip" in out:
            return None
    if out.startswith("[空文件"):
        return None
    text = out.strip()
    return text or None


def prepare_file(account_dir: str, packed, xml_text: str, create_time) -> PreparedMedia:
    name = _extract_file_name(packed, xml_text)
    if not name:
        return PreparedMedia(status="failed", detail="file_name_missing")
    path = locate_file_path(account_dir, name, create_time)
    if not path or not os.path.isfile(path):
        return PreparedMedia(status="failed", detail="file_missing")
    try:
        data = Path(path).read_bytes()
    except OSError:
        return PreparedMedia(status="failed", detail="file_unreadable")
    if _is_archive(path, data):
        return PreparedMedia(status="failed", detail="archive_no_extract")
    ext = os.path.splitext(path)[1].lower()
    if ext in OFFICE_EXTS:
        text = _extract_office_text(path)
        if not text:
            return PreparedMedia(status="failed", detail="office_extract_failed")
        body = "用户发来文件 %s，内容如下：\n%s" % (name, text[:MAX_TEXT_CHARS])
        return PreparedMedia(status="ok", text=body, detail="office_ok")
    if _looks_like_text(data):
        text = _decode_text_bytes(data).strip()
        if not text:
            return PreparedMedia(status="failed", detail="empty_text")
        body = "用户发来文件 %s，内容如下：\n%s" % (name, text[:MAX_TEXT_CHARS])
        return PreparedMedia(status="ok", text=body, detail="text_ok")
    return PreparedMedia(status="failed", detail="binary_unsupported")


def prepare_private_media(
    media_kind: str,
    *,
    data_root: str | None,
    table: str | None,
    packed_info=None,
    message_text: str = "",
    create_time=None,
) -> PreparedMedia:
    kind = (media_kind or "").strip()
    if kind in ("视频", "语音"):
        return PreparedMedia(status="unsupported", detail=kind)
    account_dir = resolve_account_dir(data_root)
    if not account_dir:
        return PreparedMedia(status="failed", detail="account_dir_missing")
    session_hash = session_hash_from_table(table)
    cleaned = clean_account_wxid(os.path.basename(account_dir))
    if kind == "图片":
        if not session_hash:
            return PreparedMedia(status="failed", detail="session_hash_missing")
        return prepare_image(account_dir, session_hash, packed_info, create_time, cleaned)
    if kind == "文件":
        return prepare_file(account_dir, packed_info, message_text or "", create_time)
    return PreparedMedia(status="failed", detail="unknown_media")
