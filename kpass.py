#!/usr/bin/env python3
import argparse
import base64
import csv
import getpass
import hashlib
import hmac
import io
import json
import math
import os
import platform
import re
import secrets
import shutil
import string
import struct
import subprocess
import sys
import threading
import time
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

DEFAULTS = {
    "vault_path": "vault.kpass",
    "backup_keep": 5,
    "auto_lock_seconds": 300,
    "clipboard_clear_seconds": 20,
    "password_env": "KPASS_PASSWORD",
    "kdf": {
        "name": "argon2id",
        "iterations": 3,
        "lanes": 4,
        "memory_kib": 65536,
        "scrypt_n": 32768,
        "scrypt_r": 8,
        "scrypt_p": 1,
        "salt_bytes": 16,
    },
    "generator": {
        "length": 20,
        "lower": True,
        "upper": True,
        "digits": True,
        "symbols": True,
        "symbol_set": "!@#$%^&*()-_=+[]{};:,.?",
        "avoid_ambiguous": True,
        "passphrase_words": 5,
        "passphrase_separator": "-",
        "wordlist_path": "words.txt",
    },
    "totp": {"digits": 6, "period": 30, "algorithm": "sha1"},
    "audit": {
        "min_length": 12,
        "min_score": 60,
        "old_days": 365,
        "hibp_enabled": False,
        "hibp_url": "https://api.pwnedpasswords.com/range/",
        "hibp_timeout": 8,
    },
    "common_passwords": [
        "123456", "123456789", "password", "qwerty", "abc123", "letmein",
        "admin", "welcome", "monkey", "dragon", "football", "iloveyou",
        "12345678", "12345", "123123", "sunshine", "princess", "solo",
        "starwars", "whatever", "freedom", "trustno1", "killsis", "zerobyte",
    ],
}

MAGIC = "KPASS1"


class VaultError(Exception):
    pass


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def b64e(raw):
    return base64.b64encode(raw).decode()


def b64d(text):
    return base64.b64decode(text.encode())


def merge(base, extra):
    out = dict(base)
    for key, val in (extra or {}).items():
        if isinstance(val, dict) and isinstance(out.get(key), dict):
            out[key] = merge(out[key], val)
        else:
            out[key] = val
    return out


def load_config(path):
    cfg = json.loads(json.dumps(DEFAULTS))
    chosen = path or os.environ.get("KPASS_CONFIG") or "config.json"
    if Path(chosen).exists():
        try:
            cfg = merge(cfg, json.loads(Path(chosen).read_text()))
        except (OSError, ValueError) as exc:
            raise VaultError(f"bad config {chosen}: {exc}")
    if os.environ.get("KPASS_VAULT"):
        cfg["vault_path"] = os.environ["KPASS_VAULT"]
    return cfg


def wipe(buf):
    if isinstance(buf, bytearray):
        for i in range(len(buf)):
            buf[i] = 0


def derive(password, salt, kdf_cfg, keyfile=None):
    material = password.encode()
    if keyfile:
        try:
            digest = hashlib.sha256(Path(keyfile).read_bytes()).digest()
        except OSError as exc:
            raise VaultError(f"cannot read keyfile: {exc}")
        material = material + b"|" + digest
    if kdf_cfg.get("name") == "scrypt":
        kdf = Scrypt(salt=salt, length=32, n=int(kdf_cfg["scrypt_n"]),
                     r=int(kdf_cfg["scrypt_r"]), p=int(kdf_cfg["scrypt_p"]))
    else:
        kdf = Argon2id(salt=salt, length=32,
                       iterations=int(kdf_cfg["iterations"]),
                       lanes=int(kdf_cfg["lanes"]),
                       memory_cost=int(kdf_cfg["memory_kib"]))
    return bytearray(kdf.derive(material))


class Vault:
    def __init__(self, path, cfg):
        self.path = Path(path)
        self.cfg = cfg
        self.key = None
        self.header = None
        self.data = {"entries": []}
        self.last_activity = time.time()
        self.locked = True

    def touch(self, at=None):
        self.last_activity = time.time() if at is None else at

    def check_auto_lock(self, at=None):
        limit = int(self.cfg.get("auto_lock_seconds") or 0)
        if self.locked or not limit:
            return False
        moment = time.time() if at is None else at
        if moment - self.last_activity >= limit:
            self.lock()
            return True
        return False

    def lock(self):
        wipe(self.key)
        self.key = None
        self.data = {"entries": []}
        self.locked = True

    def require_open(self):
        if self.check_auto_lock():
            raise VaultError("vault auto-locked, unlock again")
        if self.locked:
            raise VaultError("vault is locked")
        self.touch()

    def create(self, password, keyfile=None):
        if self.path.exists():
            raise VaultError(f"{self.path} already exists")
        if len(password) < 8:
            raise VaultError("master password needs at least 8 characters")
        kdf_cfg = dict(self.cfg["kdf"])
        salt = secrets.token_bytes(int(kdf_cfg["salt_bytes"]))
        kek = derive(password, salt, kdf_cfg, keyfile)
        self.key = bytearray(secrets.token_bytes(32))
        wrap_nonce = secrets.token_bytes(12)
        wrapped = AESGCM(bytes(kek)).encrypt(wrap_nonce, bytes(self.key), MAGIC.encode())
        wipe(kek)
        self.header = {
            "magic": MAGIC,
            "version": 1,
            "created": now_iso(),
            "kdf": dict(kdf_cfg, salt=b64e(salt)),
            "keyfile": bool(keyfile),
            "wrap_nonce": b64e(wrap_nonce),
            "wrapped_key": b64e(wrapped),
        }
        self.data = {"entries": []}
        self.locked = False
        self.touch()
        self.save()

    def unlock(self, password, keyfile=None):
        try:
            blob = json.loads(self.path.read_text())
        except OSError:
            raise VaultError(f"no vault at {self.path}, run init first")
        except ValueError:
            raise VaultError("vault file is not readable, wrong file or corrupted")
        if blob.get("magic") != MAGIC:
            raise VaultError("not a kpass vault")
        if blob.get("keyfile") and not keyfile:
            raise VaultError("this vault needs its keyfile")
        kdf_cfg = blob["kdf"]
        kek = derive(password, b64d(kdf_cfg["salt"]), kdf_cfg, keyfile)
        try:
            raw_key = AESGCM(bytes(kek)).decrypt(
                b64d(blob["wrap_nonce"]), b64d(blob["wrapped_key"]), MAGIC.encode())
        except InvalidTag:
            wipe(kek)
            raise VaultError("wrong master password" + (" or keyfile" if keyfile else ""))
        wipe(kek)
        try:
            plain = AESGCM(raw_key).decrypt(
                b64d(blob["data_nonce"]), b64d(blob["data"]), MAGIC.encode())
        except InvalidTag:
            raise VaultError("vault data failed integrity check, file was tampered with or corrupted")
        self.header = {k: blob[k] for k in
                       ("magic", "version", "created", "kdf", "keyfile", "wrap_nonce", "wrapped_key")}
        self.key = bytearray(raw_key)
        self.data = json.loads(plain.decode())
        self.locked = False
        self.touch()
        return self

    def save(self):
        if self.locked or self.key is None:
            raise VaultError("vault is locked")
        nonce = secrets.token_bytes(12)
        plain = json.dumps(self.data).encode()
        blob = dict(self.header)
        blob["data_nonce"] = b64e(nonce)
        blob["data"] = b64e(AESGCM(bytes(self.key)).encrypt(nonce, plain, MAGIC.encode()))
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.exists():
            self.rotate_backups()
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        tmp.write_text(json.dumps(blob, indent=2))
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, self.path)
        self.touch()

    def rotate_backups(self):
        keep = int(self.cfg.get("backup_keep") or 0)
        if keep <= 0:
            return
        oldest = Path(str(self.path) + f".bak.{keep}")
        if oldest.exists():
            oldest.unlink()
        for i in range(keep - 1, 0, -1):
            src = Path(str(self.path) + f".bak.{i}")
            if src.exists():
                os.replace(src, Path(str(self.path) + f".bak.{i + 1}"))
        shutil.copyfile(self.path, Path(str(self.path) + ".bak.1"))

    def change_master(self, old_password, new_password, keyfile=None, new_keyfile=None):
        self.require_open()
        probe = Vault(self.path, self.cfg)
        probe.unlock(old_password, keyfile)
        probe.lock()
        if len(new_password) < 8:
            raise VaultError("master password needs at least 8 characters")
        kdf_cfg = dict(self.cfg["kdf"])
        salt = secrets.token_bytes(int(kdf_cfg["salt_bytes"]))
        use_keyfile = new_keyfile if new_keyfile is not None else keyfile
        kek = derive(new_password, salt, kdf_cfg, use_keyfile)
        wrap_nonce = secrets.token_bytes(12)
        wrapped = AESGCM(bytes(kek)).encrypt(wrap_nonce, bytes(self.key), MAGIC.encode())
        wipe(kek)
        self.header["kdf"] = dict(kdf_cfg, salt=b64e(salt))
        self.header["keyfile"] = bool(use_keyfile)
        self.header["wrap_nonce"] = b64e(wrap_nonce)
        self.header["wrapped_key"] = b64e(wrapped)
        self.save()

    def entries(self):
        self.require_open()
        return self.data["entries"]

    def find(self, ref):
        hits = [e for e in self.entries()
                if e["id"] == ref or e["title"].lower() == ref.lower()]
        if not hits:
            hits = [e for e in self.entries() if ref.lower() in e["title"].lower()]
        if not hits:
            raise VaultError(f"no entry matching {ref!r}")
        if len(hits) > 1:
            names = ", ".join(f"{e['title']} ({e['id'][:8]})" for e in hits)
            raise VaultError(f"ambiguous, matches: {names}")
        return hits[0]

    def add(self, fields):
        self.require_open()
        stamp = now_iso()
        entry = {
            "id": uuid.uuid4().hex,
            "title": fields["title"],
            "username": fields.get("username", ""),
            "password": fields.get("password", ""),
            "url": fields.get("url", ""),
            "notes": fields.get("notes", ""),
            "tags": fields.get("tags") or [],
            "folder": fields.get("folder", ""),
            "totp_secret": fields.get("totp_secret", ""),
            "created": stamp,
            "updated": stamp,
            "password_changed": stamp,
        }
        self.data["entries"].append(entry)
        self.save()
        return entry

    def edit(self, ref, fields):
        entry = self.find(ref)
        for key in ("title", "username", "url", "notes", "folder", "totp_secret"):
            if fields.get(key) is not None:
                entry[key] = fields[key]
        if fields.get("tags") is not None:
            entry["tags"] = fields["tags"]
        if fields.get("password") is not None:
            entry["password"] = fields["password"]
            entry["password_changed"] = now_iso()
        entry["updated"] = now_iso()
        self.save()
        return entry

    def delete(self, ref):
        entry = self.find(ref)
        self.data["entries"] = [e for e in self.data["entries"] if e["id"] != entry["id"]]
        self.save()
        return entry

    def search(self, query):
        q = query.lower()
        out = []
        for e in self.entries():
            hay = " ".join([e["title"], e["username"], e["url"], e["notes"],
                            e["folder"], " ".join(e["tags"])]).lower()
            if q in hay:
                out.append(e)
        return out


def gen_password(cfg, length=None, passphrase=False):
    g = cfg["generator"]
    if passphrase:
        words = load_words(cfg)
        count = int(g["passphrase_words"])
        picked = [secrets.choice(words) for _ in range(count)]
        entropy = count * math.log2(len(words))
        return g["passphrase_separator"].join(picked), entropy
    pools = []
    if g["lower"]:
        pools.append(string.ascii_lowercase)
    if g["upper"]:
        pools.append(string.ascii_uppercase)
    if g["digits"]:
        pools.append(string.digits)
    if g["symbols"]:
        pools.append(g["symbol_set"])
    if not pools:
        raise VaultError("generator has every character class disabled")
    if g["avoid_ambiguous"]:
        pools = ["".join(c for c in pool if c not in "lI1O0") for pool in pools]
    size = int(length or g["length"])
    if size < len(pools):
        raise VaultError("length too small for the enabled character classes")
    chars = [secrets.choice(pool) for pool in pools]
    whole = "".join(pools)
    chars += [secrets.choice(whole) for _ in range(size - len(chars))]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars), size * math.log2(len(whole))


def load_words(cfg):
    path = Path(cfg["generator"]["wordlist_path"])
    candidates = [path, Path(__file__).resolve().parent / path.name]
    for cand in candidates:
        if cand.exists():
            words = [w.strip() for w in cand.read_text().splitlines() if w.strip()]
            if len(words) >= 50:
                return words
    raise VaultError("wordlist not found or too small, check generator.wordlist_path")


def totp_code(secret, cfg, at=None, digits=None, period=None, algorithm=None):
    t = cfg["totp"]
    digits = int(digits or t["digits"])
    period = int(period or t["period"])
    algorithm = (algorithm or t["algorithm"]).lower()
    cleaned = re.sub(r"[\s-]", "", secret).upper()
    cleaned += "=" * (-len(cleaned) % 8)
    try:
        key = base64.b32decode(cleaned)
    except Exception:
        raise VaultError("bad TOTP secret, expected base32")
    moment = time.time() if at is None else at
    counter = int(moment // period)
    digest = hmac.new(key, struct.pack(">Q", counter),
                      getattr(hashlib, algorithm)).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    code = str(value % (10 ** digits)).zfill(digits)
    remaining = period - int(moment % period)
    return code, remaining


def strength(password, cfg):
    if not password:
        return 0, ["empty"]
    issues = []
    score = 0
    score += min(len(password), 24) * 2
    classes = sum([
        any(c.islower() for c in password),
        any(c.isupper() for c in password),
        any(c.isdigit() for c in password),
        any(not c.isalnum() for c in password),
    ])
    score += classes * 9
    if len(password) < int(cfg["audit"]["min_length"]):
        issues.append("short")
        score -= 18
    if classes <= 1:
        issues.append("one character class")
        score -= 15
    lowered = password.lower()
    for common in cfg["common_passwords"]:
        if common in lowered:
            issues.append("contains a common password")
            score -= 35
            break
    if re.search(r"(.)\1\1", password):
        issues.append("repeated characters")
        score -= 8
    if re.search(r"0123|1234|2345|3456|4567|5678|6789|abcd|qwerty|asdf", lowered):
        issues.append("keyboard or number sequence")
        score -= 12
    if re.search(r"(19|20)\d\d", password):
        issues.append("looks like a year")
        score -= 6
    return max(0, min(100, score)), issues


def hibp_count(password, cfg):
    digest = hashlib.sha1(password.encode()).hexdigest().upper()
    url = cfg["audit"]["hibp_url"] + digest[:5]
    req = urllib.request.Request(url, headers={"User-Agent": "killsis-pass"})
    with urllib.request.urlopen(req, timeout=int(cfg["audit"]["hibp_timeout"])) as resp:
        body = resp.read().decode()
    for line in body.splitlines():
        suffix, _, count = line.partition(":")
        if suffix.strip() == digest[5:]:
            return int(count)
    return 0


def audit(vault, cfg, use_hibp=False):
    rows = []
    seen = {}
    for e in vault.entries():
        seen.setdefault(e["password"], []).append(e["title"])
    cutoff_days = int(cfg["audit"]["old_days"])
    for e in vault.entries():
        score, issues = strength(e["password"], cfg)
        if score < int(cfg["audit"]["min_score"]):
            issues.append(f"weak score {score}")
        if e["password"] and len(seen[e["password"]]) > 1:
            others = [t for t in seen[e["password"]] if t != e["title"]]
            issues.append("reused with " + ", ".join(others))
        try:
            changed = datetime.fromisoformat(e["password_changed"])
            age = (datetime.now(timezone.utc) - changed).days
            if age > cutoff_days:
                issues.append(f"password is {age} days old")
        except (ValueError, KeyError):
            pass
        if not e["totp_secret"]:
            issues.append("no TOTP")
        if use_hibp and e["password"]:
            try:
                found = hibp_count(e["password"], cfg)
                if found:
                    issues.append(f"seen in breaches {found} times")
            except Exception as exc:
                issues.append(f"breach check failed ({exc.__class__.__name__})")
        if issues:
            rows.append((e["title"], score, issues))
    return rows


def clipboard_put(text):
    system = platform.system()
    if system == "Windows":
        proc = subprocess.run(["clip"], input=text.encode(), check=False)
        return proc.returncode == 0
    if system == "Darwin":
        proc = subprocess.run(["pbcopy"], input=text.encode(), check=False)
        return proc.returncode == 0
    for cmd in (["wl-copy"], ["xclip", "-selection", "clipboard"], ["xsel", "--clipboard", "--input"]):
        if shutil.which(cmd[0]):
            proc = subprocess.run(cmd, input=text.encode(), check=False)
            return proc.returncode == 0
    return False


def copy_with_clear(text, cfg):
    if not clipboard_put(text):
        raise VaultError("no clipboard tool found on this system")
    seconds = int(cfg.get("clipboard_clear_seconds") or 0)
    if seconds > 0:
        timer = threading.Timer(seconds, clipboard_put, args=("",))
        timer.daemon = True
        timer.start()
        return seconds
    return 0


CSV_FIELDS = ["title", "username", "password", "url", "notes", "folder", "tags", "totp_secret"]


def export_csv(vault, out_path):
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=CSV_FIELDS)
    writer.writeheader()
    for e in vault.entries():
        row = {k: e.get(k, "") for k in CSV_FIELDS}
        row["tags"] = ";".join(e["tags"])
        writer.writerow(row)
    Path(out_path).write_text(buf.getvalue())
    try:
        os.chmod(out_path, 0o600)
    except OSError:
        pass
    return len(vault.entries())


def import_csv(vault, in_path):
    count = 0
    with open(in_path, newline="") as fh:
        for row in csv.DictReader(fh):
            title = (row.get("title") or row.get("name") or "").strip()
            if not title:
                continue
            vault.add({
                "title": title,
                "username": row.get("username", "") or "",
                "password": row.get("password", "") or "",
                "url": row.get("url", "") or "",
                "notes": row.get("notes", "") or "",
                "folder": row.get("folder", "") or "",
                "tags": [t.strip() for t in (row.get("tags") or "").split(";") if t.strip()],
                "totp_secret": row.get("totp_secret", "") or "",
            })
            count += 1
    return count


def ask_master(cfg, confirm=False):
    env_name = cfg["password_env"]
    if os.environ.get(env_name):
        return os.environ[env_name]
    first = getpass.getpass("master password: ")
    if confirm:
        second = getpass.getpass("again: ")
        if first != second:
            raise VaultError("passwords do not match")
    return first


def open_vault(args, cfg):
    vault = Vault(args.vault or cfg["vault_path"], cfg)
    vault.unlock(ask_master(cfg), args.keyfile)
    return vault


def show_entry(e, reveal=False):
    lines = [f"{e['title']}  ({e['id'][:8]})"]
    if e["folder"]:
        lines.append(f"  folder: {e['folder']}")
    if e["username"]:
        lines.append(f"  user: {e['username']}")
    lines.append(f"  pass: {e['password'] if reveal else '********'}")
    if e["url"]:
        lines.append(f"  url: {e['url']}")
    if e["tags"]:
        lines.append("  tags: " + ", ".join(e["tags"]))
    if e["totp_secret"]:
        lines.append("  totp: set")
    if e["notes"]:
        lines.append(f"  notes: {e['notes']}")
    lines.append(f"  changed: {e['password_changed'][:10]}")
    return "\n".join(lines)


def entry_fields(args, cfg, for_edit=False):
    password = getattr(args, "password", None)
    if getattr(args, "generate", False):
        password, entropy = gen_password(cfg, getattr(args, "length", None),
                                         getattr(args, "passphrase", False))
        print(f"generated password, about {entropy:.0f} bits of entropy")
    elif password is None and not for_edit:
        password = getpass.getpass("entry password (blank to generate): ")
        if not password:
            password, entropy = gen_password(cfg)
            print(f"generated password, about {entropy:.0f} bits of entropy")
    tags = None
    if getattr(args, "tags", None) is not None:
        tags = [t.strip() for t in args.tags.split(",") if t.strip()]
    return {
        "title": getattr(args, "title", None),
        "username": getattr(args, "username", None),
        "password": password,
        "url": getattr(args, "url", None),
        "notes": getattr(args, "notes", None),
        "folder": getattr(args, "folder", None),
        "tags": tags,
        "totp_secret": getattr(args, "totp", None),
    }


def run_shell(vault, cfg):
    print("kpass shell. commands: list, search <q>, get <title>, totp <title>, gen, audit, lock, quit")
    while True:
        if vault.check_auto_lock():
            print("auto-locked")
            return
        try:
            line = input("kpass> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            vault.lock()
            return
        if vault.check_auto_lock():
            print("auto-locked")
            return
        vault.touch()
        parts = line.split(maxsplit=1)
        if not parts:
            continue
        cmd = parts[0].lower()
        arg = parts[1] if len(parts) > 1 else ""
        try:
            if cmd in ("quit", "exit", "lock"):
                vault.lock()
                print("locked")
                return
            if cmd == "list":
                for e in vault.entries():
                    print(f"{e['title']}  {e['username']}")
            elif cmd == "search":
                for e in vault.search(arg):
                    print(show_entry(e))
            elif cmd == "get":
                entry = vault.find(arg)
                secs = copy_with_clear(entry["password"], cfg)
                print(show_entry(entry))
                print(f"password copied, clipboard clears in {secs}s" if secs else "password copied")
            elif cmd == "totp":
                entry = vault.find(arg)
                if not entry["totp_secret"]:
                    print("no TOTP secret on that entry")
                else:
                    code, left = totp_code(entry["totp_secret"], cfg)
                    print(f"{code}  ({left}s left)")
            elif cmd == "gen":
                password, entropy = gen_password(cfg)
                print(f"{password}  (about {entropy:.0f} bits)")
            elif cmd == "audit":
                print_audit(vault, cfg, False)
            else:
                print("unknown command")
        except VaultError as exc:
            print(f"error: {exc}")


def print_audit(vault, cfg, use_hibp):
    rows = audit(vault, cfg, use_hibp)
    if not rows:
        print("audit clean, nothing flagged")
        return 0
    for title, score, issues in rows:
        print(f"{title}  score {score}")
        for issue in issues:
            print(f"  - {issue}")
    return 1


def build_parser():
    p = argparse.ArgumentParser(prog="kpass", description="killsis-pass local password manager")
    p.add_argument("--config")
    p.add_argument("--vault")
    p.add_argument("--keyfile")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init")
    add = sub.add_parser("add")
    add.add_argument("title")
    add.add_argument("--username")
    add.add_argument("--password")
    add.add_argument("--generate", action="store_true")
    add.add_argument("--length", type=int)
    add.add_argument("--passphrase", action="store_true")
    add.add_argument("--url")
    add.add_argument("--notes")
    add.add_argument("--folder")
    add.add_argument("--tags")
    add.add_argument("--totp")
    get = sub.add_parser("get")
    get.add_argument("ref")
    get.add_argument("--show", action="store_true")
    get.add_argument("--copy", action="store_true")
    edit = sub.add_parser("edit")
    edit.add_argument("ref")
    edit.add_argument("--title")
    edit.add_argument("--username")
    edit.add_argument("--password")
    edit.add_argument("--generate", action="store_true")
    edit.add_argument("--length", type=int)
    edit.add_argument("--passphrase", action="store_true")
    edit.add_argument("--url")
    edit.add_argument("--notes")
    edit.add_argument("--folder")
    edit.add_argument("--tags")
    edit.add_argument("--totp")
    rm = sub.add_parser("rm")
    rm.add_argument("ref")
    sub.add_parser("list")
    search = sub.add_parser("search")
    search.add_argument("query")
    totp = sub.add_parser("totp")
    totp.add_argument("ref")
    gen = sub.add_parser("gen")
    gen.add_argument("--length", type=int)
    gen.add_argument("--passphrase", action="store_true")
    aud = sub.add_parser("audit")
    aud.add_argument("--hibp", action="store_true")
    exp = sub.add_parser("export")
    exp.add_argument("path")
    exp.add_argument("--csv", action="store_true")
    imp = sub.add_parser("import")
    imp.add_argument("path")
    imp.add_argument("--csv", action="store_true")
    pw = sub.add_parser("passwd")
    pw.add_argument("--new-keyfile")
    sub.add_parser("shell")
    sub.add_parser("status")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        cfg = load_config(args.config)
        if args.cmd == "gen":
            password, entropy = gen_password(cfg, args.length, args.passphrase)
            print(password)
            print(f"about {entropy:.0f} bits of entropy", file=sys.stderr)
            return 0
        if args.cmd == "init":
            vault = Vault(args.vault or cfg["vault_path"], cfg)
            vault.create(ask_master(cfg, confirm=True), args.keyfile)
            print(f"vault created at {vault.path}")
            vault.lock()
            return 0
        vault = open_vault(args, cfg)
        try:
            if args.cmd == "add":
                fields = entry_fields(args, cfg)
                fields["title"] = args.title
                for key in ("username", "url", "notes", "folder", "totp_secret"):
                    fields[key] = fields[key] or ""
                fields["tags"] = fields["tags"] or []
                entry = vault.add(fields)
                print(f"added {entry['title']} ({entry['id'][:8]})")
            elif args.cmd == "get":
                entry = vault.find(args.ref)
                print(show_entry(entry, reveal=args.show))
                if args.copy:
                    secs = copy_with_clear(entry["password"], cfg)
                    if secs:
                        print(f"copied, waiting {secs}s then clearing clipboard")
                        time.sleep(secs)
                    else:
                        print("copied")
            elif args.cmd == "edit":
                entry = vault.edit(args.ref, entry_fields(args, cfg, for_edit=True))
                print(f"updated {entry['title']}")
            elif args.cmd == "rm":
                entry = vault.delete(args.ref)
                print(f"deleted {entry['title']}")
            elif args.cmd == "list":
                for e in vault.entries():
                    where = f" [{e['folder']}]" if e["folder"] else ""
                    print(f"{e['title']}{where}  {e['username']}")
            elif args.cmd == "search":
                hits = vault.search(args.query)
                for e in hits:
                    print(show_entry(e))
                if not hits:
                    print("no matches")
            elif args.cmd == "totp":
                entry = vault.find(args.ref)
                if not entry["totp_secret"]:
                    raise VaultError("that entry has no TOTP secret")
                code, left = totp_code(entry["totp_secret"], cfg)
                print(f"{code}  ({left}s left)")
            elif args.cmd == "audit":
                use_hibp = args.hibp or bool(cfg["audit"]["hibp_enabled"])
                return print_audit(vault, cfg, use_hibp)
            elif args.cmd == "export":
                if args.csv:
                    count = export_csv(vault, args.path)
                    print(f"exported {count} entries to {args.path} (plaintext, guard that file)")
                else:
                    shutil.copyfile(vault.path, args.path)
                    print(f"encrypted backup written to {args.path}")
            elif args.cmd == "import":
                if args.csv:
                    count = import_csv(vault, args.path)
                    print(f"imported {count} entries")
                else:
                    probe = Vault(args.path, cfg)
                    probe.unlock(ask_master(cfg), args.keyfile)
                    probe.lock()
                    vault.rotate_backups()
                    shutil.copyfile(args.path, vault.path)
                    print("vault replaced from encrypted backup, previous vault kept as .bak.1")
            elif args.cmd == "passwd":
                old = ask_master(cfg)
                new = getpass.getpass("new master password: ")
                if new != getpass.getpass("again: "):
                    raise VaultError("passwords do not match")
                vault.change_master(old, new, args.keyfile, args.new_keyfile)
                print("master password changed")
            elif args.cmd == "shell":
                run_shell(vault, cfg)
            elif args.cmd == "status":
                print(f"vault: {vault.path}")
                print(f"entries: {len(vault.entries())}")
                print(f"kdf: {vault.header['kdf']['name']}")
                print(f"keyfile: {'yes' if vault.header['keyfile'] else 'no'}")
                print(f"auto-lock: {cfg['auto_lock_seconds']}s")
            return 0
        finally:
            vault.lock()
    except VaultError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
