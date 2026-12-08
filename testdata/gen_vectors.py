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
MAX_ITEMS = 5000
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


if __name__ == "__main__":
    main()
