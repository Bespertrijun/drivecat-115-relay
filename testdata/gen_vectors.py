#!/usr/bin/env python3
"""生成 dc115-v1 测试向量（testdata/vectors.json），同时是协议的 Python 参考实现。

依赖：cryptography。用法：python testdata/gen_vectors.py
"""
import base64
import gzip
import hashlib
import hmac
import json
import os
import re
import zlib
from pathlib import Path
from urllib.parse import unquote

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

SALT = b"dc115-salt-v1"
AAD = b"dc115-manifest-v1"
ASCII_WS = "\t\n\v\f\r "          # 提取码只去掉两端的这 6 个 ASCII 空白
MAX_SAFE_INT = 2 ** 53 - 1
MAX_PLAIN_BYTES = 16 * 1024 * 1024       # 解压后 JSON 上限（§3.2）
MAX_ITEMS = 100_000
MAX_EMPTY_DIRS = 5000
MAX_PATH_SEGMENTS = 32
MAX_SEGMENT_CHARS = 255
MAX_PATH_CHARS = 1024
_HEX40 = set("0123456789abcdef")


def b64u_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _hkdf(raw_k: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=SALT, info=info).derive(raw_k)


def derive(raw_k: bytes, pwd: str) -> dict:
    pwd_bytes = pwd.strip(ASCII_WS).encode("utf-8")
    enc_key = _hkdf(raw_k, b"dc115-enc-v1:" + pwd_bytes)
    mac_key = _hkdf(raw_k, b"dc115-mac-v1:" + pwd_bytes)
    auth_token = hashlib.sha256(b"dc115-auth-v1:" + enc_key).hexdigest()
    return {"enc_key": enc_key, "mac_key": mac_key, "auth_token": auth_token}


def encrypt_manifest(enc_key: bytes, manifest: dict, nonce: bytes) -> str:
    plain = json.dumps(manifest, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    gz = gzip.compress(plain, mtime=0)
    ct = AESGCM(enc_key).encrypt(nonce, gz, AAD)
    return base64.b64encode(b"\x01" + nonce + ct).decode()


def decrypt_manifest(enc_key: bytes, encrypted_manifest: str) -> dict:
    payload = base64.b64decode(encrypted_manifest, validate=True)
    if len(payload) <= 1 + 12 + 16 or payload[0] != 1:
        raise ValueError("bad payload")
    gz = AESGCM(enc_key).decrypt(payload[1:13], payload[13:], AAD)
    d = zlib.decompressobj(16 + zlib.MAX_WBITS)          # 只接受 gzip 封装
    plain = d.decompress(gz, MAX_PLAIN_BYTES + 1)
    if len(plain) > MAX_PLAIN_BYTES or d.unconsumed_tail:
        raise ValueError("manifest too large")            # 边解压边限长，防 gzip 炸弹
    if not d.eof or d.unused_data:
        raise ValueError("bad gzip")
    return json.loads(plain.decode("utf-8"))


def challenge_mac(mac_key: bytes, share_id: str, item_id: str, start: int, end: int, ts: int) -> str:
    msg = f"dc115-challenge-v1|{share_id}|{item_id}|{start}|{end}|{ts}".encode("utf-8")
    return hmac.new(mac_key, msg, hashlib.sha256).hexdigest()


def _is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_sha1(value) -> bool:
    return isinstance(value, str) and len(value) == 40 and set(value) <= _HEX40


def _valid_path(path) -> bool:
    if not isinstance(path, str) or not path or path.startswith("/") or path.endswith("/"):
        return False
    if "\x00" in path or "\\" in path or len(path) > MAX_PATH_CHARS:
        return False
    segs = path.split("/")
    if len(segs) > MAX_PATH_SEGMENTS:
        return False
    return all(seg not in ("", ".", "..") and len(seg) <= MAX_SEGMENT_CHARS for seg in segs)


def validate_manifest(m) -> str:
    """按 PROTOCOL.md §3.1 校验清单；合法返回 ""，否则返回原因。长度按 Unicode 码点计。"""
    if not isinstance(m, dict):
        return "not_object"
    if m.get("v") != 1 or not _is_int(m.get("v")):
        return "bad_version"
    if not isinstance(m.get("title"), str) or len(m["title"]) > 200:
        return "bad_title"
    if not _is_int(m.get("created_at")) or not 0 <= m["created_at"] <= MAX_SAFE_INT:
        return "bad_created_at"
    items = m.get("items")
    if not isinstance(items, list) or not 1 <= len(items) <= MAX_ITEMS:
        return "bad_items"
    ids, files = set(), set()
    for it in items:
        if not isinstance(it, dict):
            return "bad_item"
        if not isinstance(it.get("id"), str) or not 1 <= len(it["id"]) <= 32 or it["id"] in ids:
            return "bad_item_id"
        ids.add(it["id"])
        if not _valid_path(it.get("path")) or it["path"] in files:
            return "bad_item_path"
        files.add(it["path"])
        if not _is_int(it.get("size")) or not 0 <= it["size"] <= MAX_SAFE_INT:
            return "bad_item_size"
        if not _is_sha1(it.get("sha1")):
            return "bad_item_sha1"
        if "preid" in it and it["preid"] != "" and not _is_sha1(it["preid"]):
            return "bad_item_preid"
    dirs = m.get("empty_dirs", [])
    if not isinstance(dirs, list) or len(dirs) > MAX_EMPTY_DIRS:
        return "bad_empty_dirs"
    seen_dirs = set()
    for d in dirs:
        if not _valid_path(d) or d in seen_dirs or d in files:
            return "bad_empty_dir"
        seen_dirs.add(d)
    # 文件路径不能同时是别的路径的上级目录（"a" 与 "a/b" 冲突）
    for path in files | seen_dirs:
        segs = path.split("/")
        for i in range(1, len(segs)):
            if "/".join(segs[:i]) in files:
                return "file_dir_conflict"
    return ""


# §1：scheme 不分大小写；主机只能是 ASCII 字母数字 "-" "."（国际化域名请用 punycode）或 [IPv6]；
# 端口 1~65535；可带一个结尾 "/"。整串必须完全匹配（re.fullmatch，避免 "$" 放过结尾换行）。
_RELAY_URL_RE = re.compile(r"https?://(?:[A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])(?::([0-9]{1,5}))?/?",
                           re.IGNORECASE)


def _valid_relay_url(url: str) -> bool:
    m = _RELAY_URL_RE.fullmatch(url)
    return bool(m) and (m.group(1) is None or 1 <= int(m.group(1)) <= 65535)


def _valid_share_id(text: str) -> bool:
    return len(text) == 12 and text.isascii() and text.isalnum()


def _valid_key(text: str) -> bool:
    if len(text) != 22 or any(c not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" for c in text):
        return False
    try:
        return len(b64u_decode(text)) == 16
    except Exception:
        return False


def parse_link(text: str) -> dict:
    """解析网页短链 / dc115:// 紧凑码；旧 115:// 行不在此处理。"""
    text = text.strip(ASCII_WS)
    if text.lower().startswith("dc115://"):
        body = text[len("dc115://"):]
        body, _, key = body.partition("#")
        share_id, _, query = body.partition("?")
        relay = None
        if query:
            params = dict(p.partition("=")[::2] for p in query.split("&") if p)
            if "r" in params:
                raw = unquote(params["r"])
                if not _valid_relay_url(raw):
                    return {"error": "invalid_relay"}
                scheme, sep, rest = raw.partition("://")
                relay = scheme.lower() + sep + rest.rstrip("/")
        if not _valid_share_id(share_id):
            return {"error": "invalid_share_id"}
        if not _valid_key(key):
            return {"error": "invalid_key"}
        return {"kind": "dc115", "share_id": share_id, "key_b64u": key, "relay": relay}
    if text.lower().startswith(("http://", "https://")):
        # 不用 urlsplit：它会悄悄删掉 \t\r\n、遇到方括号会抛异常，且行为随 Python 版本变化。
        # 按 §1 显式切分：第一个 "#" 之后是 fragment，之前第一个 "?" 起是 query（忽略），
        # 剩下的部分第一个 "/" 之前是 host[:port]，之后是路径。
        scheme, _, rest = text.partition("://")
        rest, _, fragment = rest.partition("#")
        rest = rest.partition("?")[0]
        netloc, slash, path = rest.partition("/")
        segs = (slash + path).rstrip("/").split("/")
        if len(segs) != 3 or segs[1] != "s":
            return {"error": "not_a_share_link"}
        share_id = segs[2]
        frag = dict(p.partition("=")[::2] for p in fragment.split("&") if p)
        key = frag.get("k", "")
        if not _valid_share_id(share_id):
            return {"error": "invalid_share_id"}
        if not _valid_key(key):
            return {"error": "invalid_key"}
        relay = f"{scheme.lower()}://{netloc}"
        if not _valid_relay_url(relay):
            return {"error": "invalid_relay"}
        return {"kind": "web", "share_id": share_id, "key_b64u": key, "relay": relay}
    return {"error": "unrecognized"}


def main() -> None:
    k1 = bytes(range(16))
    k2 = bytes.fromhex("8f3a1c5e9b0d7f2468ace13579bdf024")
    vectors = {"version": 2, "kdf": [], "manifest": [], "challenge_mac": [], "links": [],
               "manifest_validation": []}

    for raw_k, pwd in ((k1, ""), (k1, "1234"), (k2, "提取码 "), (k2, "  Ab1  "),
                       (k1, "\t1234\r\n"), (k1, "\u30001234"), (k1, "\u00a01234\ufeff")):
        d = derive(raw_k, pwd)
        vectors["kdf"].append({
            "raw_k_b64u": b64u_encode(raw_k), "pwd": pwd,
            "enc_key_hex": d["enc_key"].hex(), "mac_key_hex": d["mac_key"].hex(),
            "auth_token": d["auth_token"],
        })

    manifest = {
        "v": 1, "title": "示例分享", "created_at": 1733500000,
        "items": [
            {"id": "1", "path": "Season 1/E01.mkv", "size": 4294967296,
             "sha1": "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678", "preid": ""},
            {"id": "2", "path": "Season 1/E02.mkv", "size": 131072,
             "sha1": "0123456789abcdef0123456789abcdef01234567",
             "preid": "0123456789abcdef0123456789abcdef01234567"},
            {"id": "3", "path": "readme.txt", "size": 0,
             "sha1": "da39a3ee5e6b4b0d3255bfef95601890afd80709"},
        ],
        "empty_dirs": ["Season 1/Extras"],
    }
    for raw_k, pwd, nonce in ((k1, "", bytes(12)), (k2, "1234", bytes(range(12)))):
        d = derive(raw_k, pwd)
        enc = encrypt_manifest(d["enc_key"], manifest, nonce)
        assert decrypt_manifest(d["enc_key"], enc) == manifest
        vectors["manifest"].append({
            "raw_k_b64u": b64u_encode(raw_k), "pwd": pwd, "nonce_hex": nonce.hex(),
            "plaintext_json": json.dumps(manifest, ensure_ascii=False, separators=(",", ":")),
            "encrypted_manifest": enc,
        })

    for raw_k, pwd, share_id, item_id, start, end, ts in (
        (k1, "", "aB3k9Xm2Qp7Z", "1", 1048576, 1179647, 1733500123),
        (k2, "1234", "Zz9yX8wV7uT6", "42", 0, 0, 1700000000),
    ):
        d = derive(raw_k, pwd)
        vectors["challenge_mac"].append({
            "raw_k_b64u": b64u_encode(raw_k), "pwd": pwd, "share_id": share_id,
            "item_id": item_id, "start": start, "end": end, "ts": ts,
            "mac": challenge_mac(d["mac_key"], share_id, item_id, start, end, ts),
        })

    key = b64u_encode(k1)
    for link in (
        f"https://relay.example.com/s/aB3k9Xm2Qp7Z#k={key}",
        f"  https://relay.example.com:8443/s/aB3k9Xm2Qp7Z/#k={key}  ",
        f"dc115://aB3k9Xm2Qp7Z#{key}",
        f"dc115://aB3k9Xm2Qp7Z?r=https%3A%2F%2Fmy.relay.net%2F#{key}",
        f"DC115://aB3k9Xm2Qp7Z#{key}",
        "https://relay.example.com/s/aB3k9Xm2Qp7Z",
        f"https://relay.example.com/s/short#k={key}",
        f"dc115://aB3k9Xm2Qp7Z#{key[:-1]}",
        f"dc115://aB3k9Xm2Qp7Z?r=ftp%3A%2F%2Fx#{key}",
        f"dc115://aB3k9Xm2Qp7Z?r=https%3A%2F%2Fx.com%23y#{key}",
        f"dc115://aB3k9Xm2Qp7Z?r=https%3A%2F%2Fu%40x.com#{key}",
        f"dc115://aB3k9Xm2Qp7Z?r=https%3A%2F%2Fx.com%2Frelay#{key}",
        f"dc115://aB3k9Xm2Qp7Z?r=https%3A%2F%2Fx.com%3Fa%3D1#{key}",
        f"dc115://aB3k9Xm2Qp7Z?r=http%3A%2F%2F192.168.1.5%3A8080#{key}",
        f"https://relay.example.com/x/aB3k9Xm2Qp7Z#k={key}",
        "hello world",
        # v2：只去 ASCII 空白；Relay 地址按 §1 的严格语法
        f"\u3000dc115://aB3k9Xm2Qp7Z#{key}",
        f"dc115://aB3k9Xm2Qp7Z#{key}\u3000",
        f"\t dc115://aB3k9Xm2Qp7Z#{key}\r\n",
        f"dc115://aB3k9Xm2Qp7Z?r=HTTPS%3A%2F%2FRelay.Example.com%3A443#{key}",
        f"dc115://aB3k9Xm2Qp7Z?r=http%3A%2F%2F%5B%3A%3A1%5D%3A8080%2F#{key}",
        f"dc115://aB3k9Xm2Qp7Z?r=https%3A%2F%2Fx.com%3F#{key}",
        f"dc115://aB3k9Xm2Qp7Z?r=https%3A%2F%2Fx.com%2F%3F#{key}",
        f"dc115://aB3k9Xm2Qp7Z?r=https%3A%2F%2Fx.com%2F%2F#{key}",
        f"dc115://aB3k9Xm2Qp7Z?r=%20https%3A%2F%2Fx.com#{key}",
        f"dc115://aB3k9Xm2Qp7Z?r=https%3A%2F%2Fx.com%0A#{key}",
        f"dc115://aB3k9Xm2Qp7Z?r=ht%09tps%3A%2F%2Fx.com#{key}",
        f"dc115://aB3k9Xm2Qp7Z?r=https%3A%2F%2Fx%20.com#{key}",
        f"dc115://aB3k9Xm2Qp7Z?r=https%3A%2F%2Fx.com%3Aabc#{key}",
        f"dc115://aB3k9Xm2Qp7Z?r=https%3A%2F%2Fx.com%3A99999#{key}",
        f"dc115://aB3k9Xm2Qp7Z?r=https%3A%2F%2Fx.com%3A0#{key}",
        f"dc115://aB3k9Xm2Qp7Z?r=https%3A%2F%2Fx.com%3A#{key}",
        f"dc115://aB3k9Xm2Qp7Z?r=https%3A%2F%2F%5B%3A%3A1#{key}",
        f"dc115://aB3k9Xm2Qp7Z?r=https%3A%2F%2Fx%EF%BC%A0y.com#{key}",
        f"dc115://aB3k9Xm2Qp7Z?r=https%3A%2F%2F%E4%BE%8B%E5%AD%90.com#{key}",
        f"dc115://aB3k9Xm2Qp7Z?r=https%3A%2F%2Fx.com%5C#{key}",
        f"dc115://aB3k9Xm2Qp7Z?r=https%3A%2F%2Fx%25.com#{key}",
        f"https://u@relay.example.com/s/aB3k9Xm2Qp7Z#k={key}",
        f"https://[::1/s/aB3k9Xm2Qp7Z#k={key}",
        f"https://relay.example.com?x=/s/aB3k9Xm2Qp7Z#k={key}",
        f"https://relay.example.com/s/aB3k9Xm2Qp7Z?from=qq#k={key}",
        f"https://relay.exa\tmple.com/s/aB3k9Xm2Qp7Z#k={key}",
        f"HTTPS://Relay.Example.com/s/aB3k9Xm2Qp7Z#x=1&k={key}",
        f"http://[::1]:8080/s/aB3k9Xm2Qp7Z#k={key}",
    ):
        vectors["links"].append({"input": link, "expected": parse_link(link)})

    def case(name, mutate):
        m = json.loads(json.dumps(manifest))
        mutate(m)
        vectors["manifest_validation"].append(
            {"name": name, "manifest": m, "valid": validate_manifest(m) == ""})

    def item(m, i):
        return m["items"][i]

    case("valid_base", lambda m: None)
    case("unknown_keys_ignored", lambda m: (m.update(extra=1), item(m, 0).update(note="x")))
    case("empty_dirs_absent", lambda m: m.pop("empty_dirs"))
    case("empty_title", lambda m: m.update(title=""))
    case("title_200_cjk", lambda m: m.update(title="字" * 200))
    case("title_201_cjk", lambda m: m.update(title="字" * 201))
    case("title_200_emoji", lambda m: m.update(title="😀" * 200))     # 400 个 UTF-16 单元，仍合法
    case("title_201_emoji", lambda m: m.update(title="😀" * 201))
    case("missing_title", lambda m: m.pop("title"))
    case("title_null", lambda m: m.update(title=None))
    case("version_2", lambda m: m.update(v=2))
    case("version_bool", lambda m: m.update(v=True))
    case("created_at_negative", lambda m: m.update(created_at=-1))
    case("created_at_float", lambda m: m.update(created_at=1.5))
    case("missing_created_at", lambda m: m.pop("created_at"))
    case("created_at_max_safe", lambda m: m.update(created_at=MAX_SAFE_INT))
    case("created_at_over_safe", lambda m: m.update(created_at=MAX_SAFE_INT + 1))
    case("items_empty", lambda m: m.update(items=[]))
    case("item_id_32_cjk", lambda m: item(m, 0).update(id="号" * 32))
    case("item_id_33", lambda m: item(m, 0).update(id="x" * 33))
    case("item_id_32_emoji", lambda m: item(m, 0).update(id="😀" * 32))
    case("item_id_33_emoji", lambda m: item(m, 0).update(id="😀" * 33))
    case("item_id_empty", lambda m: item(m, 0).update(id=""))
    case("item_id_number", lambda m: item(m, 0).update(id=1))
    case("item_id_duplicate", lambda m: item(m, 1).update(id="1"))
    for bad in ("../x", "/a", "a/", "a//b", "a/./b", "a\\b", "a\u0000b", "", ".", ".."):
        case(f"path_{bad!r}", lambda m, bad=bad: item(m, 0).update(path=bad))
    case("path_duplicate", lambda m: item(m, 1).update(path="Season 1/E01.mkv"))
    case("size_negative", lambda m: item(m, 0).update(size=-1))
    case("size_float", lambda m: item(m, 0).update(size=1.5))
    case("size_bool", lambda m: item(m, 0).update(size=True))
    case("size_max_safe", lambda m: item(m, 0).update(size=MAX_SAFE_INT))
    case("size_over_safe", lambda m: item(m, 0).update(size=MAX_SAFE_INT + 1))
    case("sha1_upper", lambda m: item(m, 0).update(sha1=item(m, 0)["sha1"].upper()))
    case("sha1_short", lambda m: item(m, 0).update(sha1="a" * 39))
    case("preid_absent", lambda m: item(m, 0).pop("preid"))
    case("preid_null", lambda m: item(m, 0).update(preid=None))
    case("preid_upper", lambda m: item(m, 1).update(preid=item(m, 1)["preid"].upper()))
    case("empty_dir_equals_file", lambda m: m.update(empty_dirs=["readme.txt"]))
    case("empty_dir_duplicate", lambda m: m.update(empty_dirs=["X", "X"]))
    case("empty_dir_bad_path", lambda m: m.update(empty_dirs=["../X"]))
    case("empty_dirs_not_list", lambda m: m.update(empty_dirs="X"))
    case("file_dir_conflict", lambda m: item(m, 2).update(path="Season 1"))
    case("file_dir_conflict_via_empty_dir", lambda m: m.update(empty_dirs=["readme.txt/sub"]))
    case("empty_dir_is_parent_of_file", lambda m: m.update(empty_dirs=["Season 1"]))
    # v2：路径深度与长度、empty_dirs 数量上限
    deep32 = "/".join(f"d{i}" for i in range(31)) + "/f.mkv"
    deep33 = "/".join(f"d{i}" for i in range(32)) + "/f.mkv"
    assert len(deep32.split("/")) == 32 and len(deep33.split("/")) == 33
    case("path_32_segments", lambda m: item(m, 0).update(path=deep32))
    case("path_33_segments", lambda m: item(m, 0).update(path=deep33))
    case("segment_255", lambda m: item(m, 0).update(path="a/" + "x" * 255))
    case("segment_256", lambda m: item(m, 0).update(path="a/" + "x" * 256))
    case("segment_255_emoji", lambda m: item(m, 0).update(path="a/" + "😀" * 255))
    case("segment_256_emoji", lambda m: item(m, 0).update(path="a/" + "😀" * 256))
    p1024 = "/".join(["x" * 255] * 3 + ["x" * 254]) + "/y"    # 每段 ≤ 255，总长 1024
    p1025 = "/".join(["x" * 255] * 4) + "/y"                  # 每段 ≤ 255，总长 1025
    assert len(p1024) == 1024 and len(p1025) == 1025
    case("path_1024_chars", lambda m: item(m, 0).update(path=p1024))
    case("path_1025_chars", lambda m: item(m, 0).update(path=p1025))
    case("empty_dir_33_segments", lambda m: m.update(empty_dirs=[deep33]))
    case("empty_dirs_5000", lambda m: m.update(empty_dirs=[f"E/{i}" for i in range(5000)]))
    case("empty_dirs_5001", lambda m: m.update(empty_dirs=[f"E/{i}" for i in range(5001)]))

    out = Path(__file__).with_name("vectors.json")
    out.write_text(json.dumps(vectors, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {out}")


# ─────────────────── dc115-group-v1（GROUPS_PROTOCOL.md）参考实现与向量 ───────────────────
# 生成 testdata/group_vectors.json。gzip 输出字节随实现而异，所以密文向量只要求：
# 解密结果与明文一致、换任何一个 wrong_aads / wrong_keys_hex 都必须解密失败。

GROUP_SALT = b"dc115-group-salt-v1"
GROUP_ID_RE = re.compile(r"[A-Za-z0-9]{12}")
INVITE_RE = re.compile(r"[A-Za-z0-9]{16}")
HANDOFF_TOKEN_RE = re.compile(r"[A-Za-z0-9_.-]{1,512}")
ITEM_ID_RE = re.compile(r"[1-9][0-9]{0,9}")
MAX_ITEM_ID = 2 ** 31 - 1
MAX_RANGE_SEGMENTS = 5000
BIND_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
B64U_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
_B64U_RE = re.compile(r"[A-Za-z0-9_-]*")

# (解码后封包上限, 解压后上限)，§4
SEAL_LIMITS = {
    "profile": (64 << 10, 256 << 10),
    "member": (16 << 10, 64 << 10),
    "card": (32 << 10, 128 << 10),
    "manifest": (2 << 20, 16 << 20),
    "cmd": (16 << 10, 64 << 10),
    "reply": (16 << 10, 64 << 10),
    "bind": (8 << 10, 32 << 10),
}
AAD_PREFIX = {
    "profile": "dc115-g-profile-v1", "member": "dc115-g-member-v1", "card": "dc115-g-card-v1",
    "manifest": "dc115-g-manifest-v1", "cmd": "dc115-g-cmd-v1", "reply": "dc115-g-cmd-reply-v1",
    "bind": "dc115-g-bind-v1",
}


def b64u_decode_strict(text, n_bytes=None):
    """严格无填充 Base64URL：只许字母表字符、无填充、规范编码（多余比特为 0）。失败返回 None。"""
    if not isinstance(text, str) or not _B64U_RE.fullmatch(text) or len(text) % 4 == 1:
        return None
    raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    if b64u_encode(raw) != text or (n_bytes is not None and len(raw) != n_bytes):
        return None
    return raw


def _hkdf_group(ikm: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=GROUP_SALT, info=info).derive(ikm)


def derive_group_keys(group_key: bytes) -> dict:
    """§3 第一层：{"meta", "post", "mac", "cmd"} → 32 字节密钥。"""
    return {n: _hkdf_group(group_key, f"dc115-group-{n}-v1".encode()) for n in ("meta", "post", "mac", "cmd")}


def derive_post_keys(keys: dict, gid: str, pid: str) -> dict:
    """§3 第二层：单帖 {"enc", "mac"}。"""
    return {
        "enc": _hkdf_group(keys["post"], f"dc115-g-post-enc-v1|{gid}|{pid}".encode("utf-8")),
        "mac": _hkdf_group(keys["mac"], f"dc115-g-post-mac-v1|{gid}|{pid}".encode("utf-8")),
    }


def group_aad(kind: str, gid: str, *parts) -> bytes:
    return "|".join([AAD_PREFIX[kind], gid, *map(str, parts)]).encode("utf-8")


def seal(key: bytes, obj, aad: bytes, nonce: bytes) -> str:
    plain = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ct = AESGCM(key).encrypt(nonce, gzip.compress(plain, mtime=0), aad)
    return base64.b64encode(b"\x01" + nonce + ct).decode()


def open_sealed(key: bytes, sealed: str, aad: bytes, kind: str):
    max_payload, max_plain = SEAL_LIMITS[kind]
    payload = base64.b64decode(sealed, validate=True)          # 非法字符 / 填充错误 → binascii.Error
    if not 1 + 12 + 16 < len(payload) <= max_payload or payload[0] != 1:
        raise ValueError("bad_payload")
    gz = AESGCM(key).decrypt(payload[1:13], payload[13:], aad)  # AAD / 密钥不符 → InvalidTag
    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    plain = d.decompress(gz, max_plain + 1)
    if len(plain) > max_plain or d.unconsumed_tail:
        raise ValueError("too_large")                          # 边解压边限长
    if not d.eof or d.unused_data:
        raise ValueError("bad_gzip")
    return json.loads(plain.decode("utf-8"))


def group_challenge_mac(post_mac_key: bytes, gid, pid, item_id, start, end, ts) -> str:
    msg = f"dc115-g-challenge-v1|{gid}|{pid}|{item_id}|{start}|{end}|{ts}".encode("utf-8")
    return hmac.new(post_mac_key, msg, hashlib.sha256).hexdigest()


def valid_item_id(value) -> bool:
    """§5.4：规范十进制 1..2147483647。"""
    return isinstance(value, str) and bool(ITEM_ID_RE.fullmatch(value)) and int(value) <= MAX_ITEM_ID


def encode_ranges(ids) -> str:
    """§7：整数集合 → 规范区间串（升序、相邻段合并）。"""
    nums = sorted({int(i) for i in ids})
    if not nums or nums[0] < 1 or nums[-1] > MAX_ITEM_ID:
        raise ValueError("bad ids")
    segs, start, prev = [], nums[0], nums[0]
    for n in nums[1:]:
        if n != prev + 1:
            segs.append((start, prev))
            start = n
        prev = n
    segs.append((start, prev))
    return ",".join(str(a) if a == b else f"{a}-{b}" for a, b in segs)


def decode_ranges(text):
    """§7：返回 "all"、[[a, b], ...]（闭区间）；任何不规范形式返回 None。"""
    if text == "all":
        return "all"
    if not isinstance(text, str) or not text:
        return None
    parts = text.split(",")
    if len(parts) > MAX_RANGE_SEGMENTS:
        return None
    segs, last = [], 0
    for part in parts:
        a_txt, dash, b_txt = part.partition("-")
        if not valid_item_id(a_txt) or (dash and not valid_item_id(b_txt)):
            return None
        a = int(a_txt)
        b = int(b_txt) if dash else a
        if dash and a >= b:
            return None
        if segs and a <= last + 1:                           # 必须升序且不相邻
            return None
        segs.append([a, b])
        last = b
    return segs


def _kv(text: str) -> dict:
    return dict(p.partition("=")[::2] for p in text.split("&") if p)


def _canonical_relay(raw: str) -> str:
    scheme, sep, rest = raw.partition("://")
    return scheme.lower() + sep + rest.rstrip("/")


def parse_group_link(text: str) -> dict:
    """§2.1：群邀请链接 / 紧凑邀请码 / 公屏入口。"""
    text = text.strip(ASCII_WS)
    low = text.lower()
    if low.startswith("dc115g://"):
        body, _, fragment = text[len("dc115g://"):].partition("#")
        gid, _, query = body.partition("?")
        params, frag, kind = _kv(query), _kv(fragment), "group_invite"
        relay_raw = unquote(params["r"]) if "r" in params else None
    elif low.startswith(("http://", "https://")):
        scheme, _, rest = text.partition("://")
        rest, _, fragment = rest.partition("#")
        rest, _, query = rest.partition("?")
        netloc, slash, path = rest.partition("/")
        segs = (slash + path).rstrip("/").split("/")
        if len(segs) != 3 or segs[1] != "g":
            return {"error": "not_a_group_link"}
        gid, params, frag = segs[2], _kv(query), _kv(fragment)
        kind = "group_invite" if ("i" in frag or "k" in frag) else "group_public"
        relay_raw = f"{scheme.lower()}://{netloc}"
    else:
        return {"error": "unrecognized"}
    post_id = params.get("p")
    if not GROUP_ID_RE.fullmatch(gid):
        return {"error": "invalid_group_id"}
    if post_id is not None and not GROUP_ID_RE.fullmatch(post_id):
        return {"error": "invalid_post_id"}
    invite = key = ""
    if kind == "group_invite":
        invite, key = frag.get("i", ""), frag.get("k", "")
        if not INVITE_RE.fullmatch(invite):
            return {"error": "invalid_invite"}
        if b64u_decode_strict(key, 16) is None:
            return {"error": "invalid_key"}
    relay = None
    if relay_raw is not None:
        if not _valid_relay_url(relay_raw):
            return {"error": "invalid_relay"}
        relay = _canonical_relay(relay_raw)
    out = {"kind": kind, "group_id": gid, "relay": relay, "post_id": post_id}
    if kind == "group_invite":
        out.update(invite_code=invite, key_b64u=key)
    return out


def _b64json(obj) -> str:
    return b64u_encode(json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))


def encode_handoff(relay, gid, pid, token, enc_key: bytes, mac_key: bytes) -> str:
    """§8：键顺序固定为 v, r, g, p, t, ek, mk。"""
    return _b64json({"v": 1, "r": relay, "g": gid, "p": pid, "t": token,
                     "ek": b64u_encode(enc_key), "mk": b64u_encode(mac_key)})


def decode_handoff(text) -> dict:
    bad = {"error": "invalid_handoff"}
    raw = b64u_decode_strict(text)
    if raw is None or not raw or len(raw) > 4096:
        return bad
    try:
        d = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return bad
    if not isinstance(d, dict) or not (_is_int(d.get("v")) and d["v"] == 1):
        return bad
    r, g, p, t = d.get("r"), d.get("g"), d.get("p"), d.get("t")
    if not isinstance(r, str) or not _valid_relay_url(r) or r != _canonical_relay(r):
        return bad
    if not all(isinstance(x, str) and GROUP_ID_RE.fullmatch(x) for x in (g, p)):
        return bad
    if not isinstance(t, str) or not HANDOFF_TOKEN_RE.fullmatch(t):
        return bad
    ek, mk = b64u_decode_strict(d.get("ek"), 32), b64u_decode_strict(d.get("mk"), 32)
    if ek is None or mk is None:
        return bad
    return {"relay": r, "group_id": g, "post_id": p, "handoff_token": t,
            "post_enc_key_hex": ek.hex(), "post_mac_key_hex": mk.hex()}


def handoff_token(hmac_key: bytes, gid, pid, mid, exp: int, max_exp=None):
    """§8.1（Relay 内部格式）：返回 (payload_json, token)。"""
    body = {"g": gid, "p": pid, "m": mid, "exp": exp}
    if max_exp is not None:
        body["max_exp"] = max_exp
    payload = json.dumps(body, separators=(",", ":")).encode()
    return payload.decode(), b64u_encode(payload) + "." + hmac.new(hmac_key, payload, hashlib.sha256).hexdigest()


def normalize_bind_code(text):
    """§1：去两端 ASCII 空白 → 必须全 ASCII → 转大写 → 8 位且全在字母表内。"""
    if not isinstance(text, str):
        return None
    code = text.strip(ASCII_WS)
    if not code.isascii():
        return None                                          # 'ſ'.upper() == 'S'，必须先拒绝非 ASCII
    code = code.upper()
    return code if len(code) == 8 and all(c in BIND_ALPHABET for c in code) else None


def _text_ok(value, lo, hi) -> bool:
    return isinstance(value, str) and lo <= len(value) <= hi and "\x00" not in value


def _int_in(value, lo, hi) -> bool:
    return _is_int(value) and lo <= value <= hi


def _v1(obj) -> bool:
    return isinstance(obj, dict) and _is_int(obj.get("v")) and obj["v"] == 1


def validate_profile(p) -> str:
    if not _v1(p):
        return "bad_version"
    if not _text_ok(p.get("name"), 1, 64):
        return "bad_name"
    if not _text_ok(p.get("description"), 0, 2000):
        return "bad_description"
    if not _text_ok(p.get("announcement"), 0, 4000):
        return "bad_announcement"
    return ""


def validate_member_profile(p) -> str:
    if not _v1(p):
        return "bad_version"
    if not _text_ok(p.get("nickname"), 1, 32):
        return "bad_nickname"
    if not _text_ok(p.get("join_note"), 0, 200):
        return "bad_join_note"
    return ""


def validate_card(c) -> str:
    if not _v1(c):
        return "bad_version"
    if not _text_ok(c.get("title"), 1, 200):
        return "bad_title"
    if not _text_ok(c.get("description"), 0, 4000):
        return "bad_description"
    tags = c.get("tags")
    if not isinstance(tags, list) or len(tags) > 16:
        return "bad_tags"
    seen = set()
    for t in tags:
        if not _text_ok(t, 1, 32) or "," in t or t != t.strip(ASCII_WS) or t in seen:
            return "bad_tag"
        seen.add(t)
    if not _int_in(c.get("file_count"), 1, MAX_ITEMS):
        return "bad_file_count"
    if not _int_in(c.get("total_size"), 0, MAX_SAFE_INT):
        return "bad_total_size"
    if not isinstance(c.get("is_series"), bool):
        return "bad_is_series"
    if not _text_ok(c.get("change_summary"), 0, 500):
        return "bad_change_summary"
    ca, ua = c.get("created_at"), c.get("updated_at")
    if not (_int_in(ca, 0, MAX_SAFE_INT) and _int_in(ua, 0, MAX_SAFE_INT)) or ca > ua:
        return "bad_times"
    return ""


def validate_group_manifest(m) -> str:
    reason = validate_manifest(m)
    if reason:
        return reason
    return "" if all(valid_item_id(it["id"]) for it in m["items"]) else "bad_item_id"


def card_matches_manifest(card, manifest) -> bool:
    return (card["file_count"] == len(manifest["items"])
            and card["total_size"] == sum(it["size"] for it in manifest["items"]))


def _expect_fail(fn) -> None:
    try:
        fn()
    except Exception:
        return
    raise AssertionError("expected failure")


def group_main() -> None:
    gk1 = bytes(range(16, 32))
    gk2 = bytes.fromhex("0f1e2d3c4b5a69788796a5b4c3d2e1f0")
    GID, GID2 = "Gr0up1Abc2De", "Other1Group2"
    PID, PID2 = "P0st1Xyz2Abc", "Zz9Post8Yy7X"
    OWNER, MID = "Own3rMid1234", "Memb3rMid567"
    INVITE, CMD_ID = "Inv1teCode2345Ab", "0123456789abcdef"
    out = {"version": 1, "kdf": [], "sealed": [], "sealed_rejects": [], "challenge_mac": [],
           "links": [], "item_ids": [], "ranges_encode": [], "ranges_decode": [], "handoff": [],
           "handoff_decode": [], "handoff_token": [], "bind_codes": [], "secret_hash": [],
           "profile_validation": [], "member_validation": [], "card_validation": [],
           "group_manifest_validation": []}

    for gk in (gk1, gk2):
        keys = derive_group_keys(gk)
        posts = []
        for gid, pid in ((GID, PID), (GID, PID2), (GID2, PID)):
            pk = derive_post_keys(keys, gid, pid)
            posts.append({"group_id": gid, "post_id": pid, "post_enc_key_hex": pk["enc"].hex(),
                          "post_mac_key_hex": pk["mac"].hex()})
        out["kdf"].append({"group_key_b64u": b64u_encode(gk), **{f"group_{n}_key_hex": k.hex() for n, k in keys.items()},
                           "posts": posts})

    keys = derive_group_keys(gk1)
    pk, pk2 = derive_post_keys(keys, GID, PID), derive_post_keys(keys, GID, PID2)
    gmanifest = {
        "v": 1, "title": "葬送的芙莉莲 S01", "created_at": 1733500000,
        "items": [
            {"id": "1", "path": "S01/E01.mkv", "size": 4294967296, "sha1": "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"},
            {"id": "2", "path": "S01/E02.mkv", "size": 131072, "sha1": "0123456789abcdef0123456789abcdef01234567",
             "preid": "0123456789abcdef0123456789abcdef01234567"},
            {"id": "7", "path": "S01/E07.mkv", "size": 0, "sha1": "da39a3ee5e6b4b0d3255bfef95601890afd80709"},
        ],
        "empty_dirs": ["S01/SPs"],
    }
    card = {"v": 1, "title": "葬送的芙莉莲 S01", "description": "BDRip 1080p，内封简繁", "tags": ["动画", "2024"],
            "file_count": 3, "total_size": 4295098368, "is_series": True, "change_summary": "新增 E07",
            "created_at": 1733500000, "updated_at": 1733600000}
    assert validate_group_manifest(gmanifest) == "" and validate_card(card) == ""
    assert card_matches_manifest(card, gmanifest)
    profile = {"v": 1, "name": "动漫互助群", "description": "只发 1080p 以上", "announcement": "周末维护 😀"}
    member = {"v": 1, "nickname": "小明", "join_note": "朋友推荐"}
    cmd = {"v": 1, "cmd": "save_post", "cmd_id": CMD_ID, "post_id": PID, "seq": 42, "ts": 1733500123}
    reply = {"v": 1, "cmd_id": CMD_ID, "ok": True, "code": "queued", "message": "已加入秒存队列：葬送的芙莉莲 S01"}
    bind = {"v": 1, "code": "K7MQ2XTA", "created_at": 1733500000}

    def add_sealed(name, kind, key, aad, obj, n, wrong_aads=(), wrong_keys=()):
        nonce = bytes([n]) * 12
        enc = seal(key, obj, aad, nonce)
        assert open_sealed(key, enc, aad, kind) == obj
        for bad in wrong_aads:
            _expect_fail(lambda: open_sealed(key, enc, bad, kind))
        for bad_key in wrong_keys:
            _expect_fail(lambda: open_sealed(bad_key, enc, aad, kind))
        out["sealed"].append({
            "name": name, "kind": kind, "key_hex": key.hex(), "aad": aad.decode(), "nonce_hex": nonce.hex(),
            "plaintext_json": json.dumps(obj, ensure_ascii=False, separators=(",", ":")), "sealed": enc,
            "wrong_aads": [a.decode() for a in wrong_aads], "wrong_keys_hex": [k.hex() for k in wrong_keys],
        })
        return enc

    add_sealed("profile", "profile", keys["meta"], group_aad("profile", GID, 3), profile, 1,
               [group_aad("profile", GID, 2), group_aad("profile", GID2, 3), group_aad("member", GID, 3)],
               [keys["cmd"]])
    add_sealed("member_profile", "member", keys["meta"], group_aad("member", GID, MID), member, 2,
               [group_aad("member", GID, OWNER), group_aad("member", GID2, MID)])
    add_sealed("card", "card", pk["enc"], group_aad("card", GID, PID, MID, 2), card, 3,
               [group_aad("card", GID, PID, MID, 1), group_aad("card", GID, PID, OWNER, 2),
                group_aad("card", GID, PID2, MID, 2), group_aad("manifest", GID, PID, MID, 2)],
               [pk2["enc"], keys["post"]])
    add_sealed("manifest", "manifest", pk["enc"], group_aad("manifest", GID, PID, MID, 2), gmanifest, 4,
               [group_aad("manifest", GID, PID, MID, 3), group_aad("card", GID, PID, MID, 2)], [pk2["enc"]])
    add_sealed("cmd", "cmd", keys["cmd"], group_aad("cmd", GID, MID, CMD_ID), cmd, 5,
               [group_aad("reply", GID, MID, CMD_ID), group_aad("cmd", GID, OWNER, CMD_ID),
                group_aad("cmd", GID, MID, "fedcba9876543210")], [keys["meta"]])
    add_sealed("cmd_reply", "reply", keys["cmd"], group_aad("reply", GID, MID, CMD_ID), reply, 6,
               [group_aad("cmd", GID, MID, CMD_ID)])
    good_bind = add_sealed("bind", "bind", keys["cmd"], group_aad("bind", GID, MID), bind, 7,
                           [group_aad("bind", GID, OWNER)])

    def reject(name, kind, key, aad, enc):
        _expect_fail(lambda: open_sealed(key, enc, aad, kind))
        out["sealed_rejects"].append({"name": name, "kind": kind, "key_hex": key.hex(),
                                      "aad": aad.decode(), "sealed": enc})

    baad = group_aad("bind", GID, MID)
    pad = "".join(hashlib.sha256(str(i).encode()).hexdigest() for i in range(320))   # 难压缩：封包 > 8 KiB
    big = seal(keys["cmd"], dict(bind, pad=pad), baad, bytes([8]) * 12)
    assert len(base64.b64decode(big)) > SEAL_LIMITS["bind"][0]
    reject("oversized_payload", "bind", keys["cmd"], baad, big)
    bomb = seal(keys["cmd"], dict(bind, pad="a" * 40000), baad, bytes([9]) * 12)  # 封包很小，解压后 > 32 KiB
    assert len(base64.b64decode(bomb)) < SEAL_LIMITS["bind"][0]
    reject("oversized_plaintext", "bind", keys["cmd"], baad, bomb)
    raw = bytearray(base64.b64decode(good_bind))
    raw[0] = 2
    reject("bad_version_byte", "bind", keys["cmd"], baad, base64.b64encode(bytes(raw)).decode())
    reject("too_short", "bind", keys["cmd"], baad, base64.b64encode(b"\x01" + bytes(28)).decode())
    reject("embedded_newline", "bind", keys["cmd"], baad, good_bind[:10] + "\n" + good_bind[10:])
    reject("not_base64", "bind", keys["cmd"], baad, "!!!!")

    for gk, pid, item_id, start, end, ts in (
        (gk1, PID, "1", 1048576, 1179647, 1733500123),
        (gk1, PID2, "305", 0, 0, 1700000000),
        (gk2, PID, "2147483647", 5, 131076, 1733500000),
    ):
        mk = derive_post_keys(derive_group_keys(gk), GID, pid)["mac"]
        out["challenge_mac"].append({
            "group_key_b64u": b64u_encode(gk), "group_id": GID, "post_id": pid, "post_mac_key_hex": mk.hex(),
            "item_id": item_id, "start": start, "end": end, "ts": ts,
            "mac": group_challenge_mac(mk, GID, pid, item_id, start, end, ts),
        })

    key = b64u_encode(gk1)
    key_nc = key[:-1] + B64U_ALPHABET[(B64U_ALPHABET.index(key[-1]) + 1) % 64]   # 多余比特非 0
    assert b64u_decode_strict(key, 16) and b64u_decode_strict(key_nc, 16) is None
    sec = f"i={INVITE}&k={key}"
    for link in (
        f"https://relay.example.com/g/{GID}#{sec}",
        f"  https://relay.example.com:8443/g/{GID}/#{sec}  ",
        f"https://relay.example.com/g/{GID}?p={PID}#k={key}&i={INVITE}",
        f"https://relay.example.com/g/{GID}?from=tg&p={PID}#{sec}",
        f"https://relay.example.com/g/{GID}",
        f"https://relay.example.com/g/{GID}/",
        f"https://relay.example.com/g/{GID}?p={PID}",
        f"https://relay.example.com/g/{GID}#x=1",
        f"https://relay.example.com/g/{GID}?p=short",
        f"https://relay.example.com/g/{GID}#i={INVITE}",
        f"https://relay.example.com/g/{GID}#k={key}",
        f"https://relay.example.com/g/{GID}#i={INVITE[:-1]}&k={key}",
        f"https://relay.example.com/g/{GID}#i={INVITE}&k={key_nc}",
        f"https://relay.example.com/g/{GID}#i={INVITE}&k={key[:-1]}",
        f"https://relay.example.com/g/{GID}#{sec}&i=Zzzzzzzzzzzzzzzz",
        f"https://relay.example.com/s/{GID}#{sec}",
        f"https://relay.example.com/g/{GID}/extra#{sec}",
        f"https://relay.example.com/g/bad!id00000#{sec}",
        f"https://relay.example.com?x=/g/{GID}#{sec}",
        f"https://u@relay.example.com/g/{GID}#{sec}",
        f"HTTPS://Relay.Example.com/g/{GID}#{sec}",
        f"http://[::1]:8080/g/{GID}#{sec}",
        f"dc115g://{GID}#{sec}",
        f"DC115G://{GID}?r=https%3A%2F%2Fmy.relay.net%2F&p={PID}#{sec}",
        f"dc115g://{GID}?r=http%3A%2F%2F192.168.1.5%3A8080#{sec}",
        f"dc115g://{GID}?r=ftp%3A%2F%2Fx#{sec}",
        f"dc115g://{GID}?r=ftp%3A%2F%2Fx#i={INVITE}",
        f"dc115g://{GID}?r=https%3A%2F%2Fx.com%2Frelay#{sec}",
        f"dc115g://{GID}",
        f"dc115g://{GID}#k={key}",
        f"dc115g://{GID}?p=bad#{sec}",
        f"dc115g://short#{sec}",
        f"\t dc115g://{GID}#{sec}\r\n",
        f"\u3000dc115g://{GID}#{sec}",
        f"dc115://{GID}#{key}",
        "hello world",
    ):
        out["links"].append({"input": link, "expected": parse_group_link(link)})

    for v in ("1", "9", "10", "305", "2147483647", "0", "01", "2147483648", "99999999999", "-1", "+1", " 1",
              "1 ", "1.0", "", "１", "abc", "1e3"):
        out["item_ids"].append({"id": v, "valid": valid_item_id(v)})

    for ids, expected in (([1], "1"), ([1, 2, 3, 5, 7, 8], "1-3,5,7-8"), ([8, 7, 5, 3, 2, 1, 1], "1-3,5,7-8"),
                          ([10, 12, 14], "10,12,14"), ([2147483646, 2147483647], "2147483646-2147483647"),
                          (list(range(1, 5001)), "1-5000")):
        assert encode_ranges(ids) == expected
        out["ranges_encode"].append({"ids": ids, "expected": expected})
    seg5000 = ",".join(str(2 * i + 1) for i in range(5000))
    seg5001 = ",".join(str(2 * i + 1) for i in range(5001))
    for text in ("all", "1", "1-3,5,7-8", "2147483647", "1-2147483647", seg5000, seg5001, "", "ALL", "1-1",
                 "3,1", "1-2,3", "1-3,3-5", "01", " 1", "1 ", "1-", "-1", "1,,2", "1,3,", "0", "2147483648",
                 "1-2-3", "5-2", "a", "+1", "１"):
        res = decode_ranges(text)
        expected = {"all": True} if res == "all" else ({"error": "bad_ranges"} if res is None else {"segments": res})
        out["ranges_decode"].append({"input": text, "expected": expected})

    hkey = bytes(range(32))
    for gid, pid, mid, exp, max_exp in (
        (GID, PID, MID, 1733501800, None),
        (GID, PID2, OWNER, 1700000000, None),
        (GID, PID, MID, 1733501800, 1733586400),
    ):
        payload, tok = handoff_token(hkey, gid, pid, mid, exp, max_exp=max_exp)
        entry = {"hmac_key_hex": hkey.hex(), "group_id": gid, "post_id": pid,
                 "member_id": mid, "exp": exp, "payload_json": payload, "token": tok}
        if max_exp is not None:
            entry["max_exp"] = max_exp
        out["handoff_token"].append(entry)
    tok = out["handoff_token"][0]["token"]
    relay = "https://relay.example.com"
    enc = encode_handoff(relay, GID, PID, tok, pk["enc"], pk["mac"])
    assert decode_handoff(enc)["post_mac_key_hex"] == pk["mac"].hex()
    out["handoff"].append({"relay": relay, "group_id": GID, "post_id": PID, "handoff_token": tok,
                           "post_enc_key_hex": pk["enc"].hex(), "post_mac_key_hex": pk["mac"].hex(), "encoded": enc})
    base = {"v": 1, "r": relay, "g": GID, "p": PID, "t": tok, "ek": b64u_encode(pk["enc"]),
            "mk": b64u_encode(pk["mac"])}
    for name, text in (
        ("valid", enc),
        ("valid_ipv6_relay", _b64json(dict(base, r="http://[::1]:8080"))),
        ("v2", _b64json(dict(base, v=2))),
        ("v_bool", _b64json(dict(base, v=True))),
        ("relay_trailing_slash", _b64json(dict(base, r=relay + "/"))),
        ("relay_upper_scheme", _b64json(dict(base, r="HTTPS://relay.example.com"))),
        ("relay_with_path", _b64json(dict(base, r=relay + "/x"))),
        ("short_group_id", _b64json(dict(base, g="short"))),
        ("token_with_space", _b64json(dict(base, t="a b"))),
        ("enc_key_31_bytes", _b64json(dict(base, ek=b64u_encode(pk["enc"][:31])))),
        ("mac_key_missing", _b64json({k: v for k, v in base.items() if k != "mk"})),
        ("padded", enc + "=" * (-len(enc) % 4) if len(enc) % 4 else enc + "=="),
        ("bad_char", enc[:-1] + "*"),
        ("not_json", b64u_encode(b"hello")),
        ("array", _b64json([1, 2])),
    ):
        out["handoff_decode"].append({"name": name, "input": text, "expected": decode_handoff(text)})

    for text in ("K7MQ2XTA", "k7mq2xta", " K7MQ2XTA\n", "K7MQ2XT", "K7MQ2XTAB", "K7MQ2XT0", "K7MQ2XTI",
                 "K7MQ2XT1", "K7MQ2XT\u017f", "\u3000K7MQ2XTA", ""):
        code = normalize_bind_code(text)
        out["bind_codes"].append({"input": text, "expected": {"code": code} if code else {"error": "invalid_bind_code"}})
    for secret in ("Inv1teCode2345Ab", b64u_encode(bytes(range(32)))):
        out["secret_hash"].append({"secret": secret, "sha256_hex": hashlib.sha256(secret.encode()).hexdigest()})

    def cases(section, validator, sample, items):
        for name, mutate in items:
            obj = json.loads(json.dumps(sample))
            mutate(obj)
            out[section].append({"name": name, "value": obj, "valid": validator(obj) == ""})

    cases("profile_validation", validate_profile, profile, [
        ("valid", lambda o: None), ("name_empty", lambda o: o.update(name="")),
        ("name_64", lambda o: o.update(name="群" * 64)), ("name_65", lambda o: o.update(name="群" * 65)),
        ("announcement_4001", lambda o: o.update(announcement="x" * 4001)),
        ("description_missing", lambda o: o.pop("description")), ("name_nul", lambda o: o.update(name="a\x00b")),
        ("v2", lambda o: o.update(v=2)), ("extra_ignored", lambda o: o.update(allow_member_invite=True)),
    ])
    cases("member_validation", validate_member_profile, member, [
        ("valid", lambda o: None), ("nickname_empty", lambda o: o.update(nickname="")),
        ("nickname_32_emoji", lambda o: o.update(nickname="😀" * 32)),
        ("nickname_33", lambda o: o.update(nickname="x" * 33)), ("join_note_201", lambda o: o.update(join_note="x" * 201)),
        ("join_note_null", lambda o: o.update(join_note=None)),
    ])
    cases("card_validation", validate_card, card, [
        ("valid", lambda o: None), ("title_empty", lambda o: o.update(title="")),
        ("title_200_emoji", lambda o: o.update(title="😀" * 200)), ("title_201", lambda o: o.update(title="x" * 201)),
        ("description_4001", lambda o: o.update(description="x" * 4001)),
        ("tags_empty", lambda o: o.update(tags=[])), ("tags_16", lambda o: o.update(tags=[f"t{i}" for i in range(16)])),
        ("tags_17", lambda o: o.update(tags=[f"t{i}" for i in range(17)])),
        ("tag_comma", lambda o: o.update(tags=["a,b"])), ("tag_duplicate", lambda o: o.update(tags=["a", "a"])),
        ("tag_case_distinct", lambda o: o.update(tags=["a", "A"])), ("tag_padded", lambda o: o.update(tags=[" a"])),
        ("tag_fullwidth_space_ok", lambda o: o.update(tags=["\u3000a"])), ("tag_33", lambda o: o.update(tags=["x" * 33])),
        ("tag_number", lambda o: o.update(tags=[1])), ("file_count_0", lambda o: o.update(file_count=0)),
        ("file_count_5001", lambda o: o.update(file_count=5001)),
        ("file_count_100000", lambda o: o.update(file_count=100000)),
        ("file_count_100001", lambda o: o.update(file_count=100001)),
        ("total_size_negative", lambda o: o.update(total_size=-1)),
        ("total_size_float", lambda o: o.update(total_size=1.5)), ("is_series_int", lambda o: o.update(is_series=1)),
        ("change_summary_501", lambda o: o.update(change_summary="x" * 501)),
        ("created_after_updated", lambda o: o.update(created_at=o["updated_at"] + 1)),
        ("updated_missing", lambda o: o.pop("updated_at")), ("v_bool", lambda o: o.update(v=True)),
    ])
    cases("group_manifest_validation", validate_group_manifest, gmanifest, [
        ("valid", lambda o: None), ("item_id_zero", lambda o: o["items"][0].update(id="0")),
        ("item_id_leading_zero", lambda o: o["items"][0].update(id="01")),
        ("item_id_alpha", lambda o: o["items"][0].update(id="a")),
        ("item_id_max", lambda o: o["items"][0].update(id="2147483647")),
        ("item_id_over_max", lambda o: o["items"][0].update(id="2147483648")),
        ("item_id_duplicate", lambda o: o["items"][1].update(id="1")),
        ("path_traversal", lambda o: o["items"][0].update(path="../x")),
    ])

    path = Path(__file__).with_name("group_vectors.json")
    path.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {path}")


if __name__ == "__main__":
    main()
    group_main()
