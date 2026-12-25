#!/usr/bin/env python3
import base64
import json
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import kpass


def fast_cfg(tmp):
    cfg = json.loads(json.dumps(kpass.DEFAULTS))
    cfg["vault_path"] = str(Path(tmp) / "vault.kpass")
    cfg["kdf"]["iterations"] = 1
    cfg["kdf"]["lanes"] = 1
    cfg["kdf"]["memory_kib"] = 8192
    cfg["generator"]["wordlist_path"] = str(Path(__file__).resolve().parent.parent / "words.txt")
    return cfg


def make_vault(tmp):
    cfg = fast_cfg(tmp)
    vault = kpass.Vault(cfg["vault_path"], cfg)
    vault.create("correct horse battery")
    return vault, cfg


def test_crud_and_search():
    with tempfile.TemporaryDirectory() as tmp:
        vault, cfg = make_vault(tmp)
        vault.add({"title": "GitHub", "username": "killsis", "password": "Str0ng!Passw0rd99",
                   "url": "https://github.com", "notes": "", "folder": "dev",
                   "tags": ["code", "main"], "totp_secret": ""})
        vault.add({"title": "Mail", "username": "zb", "password": "An0ther!GoodOne77",
                   "url": "", "notes": "recovery", "folder": "", "tags": [], "totp_secret": ""})
        assert vault.find("github")["username"] == "killsis"
        assert vault.find("git")["title"] == "GitHub"
        assert len(vault.search("code")) == 1
        assert len(vault.search("recovery")) == 1
        vault.edit("Mail", {"username": "zerobyte", "password": None, "tags": ["inbox"]})
        assert vault.find("Mail")["username"] == "zerobyte"
        old_changed = vault.find("Mail")["password_changed"]
        vault.edit("Mail", {"password": "N3w!PasswordHere"})
        assert vault.find("Mail")["password_changed"] >= old_changed
        vault.delete("Mail")
        assert len(vault.entries()) == 1
        vault.lock()
        again = kpass.Vault(cfg["vault_path"], cfg).unlock("correct horse battery")
        assert again.find("GitHub")["password"] == "Str0ng!Passw0rd99"
        again.lock()


def test_wrong_password_and_tamper():
    with tempfile.TemporaryDirectory() as tmp:
        vault, cfg = make_vault(tmp)
        vault.add({"title": "X", "password": "whatever12345"})
        vault.lock()
        try:
            kpass.Vault(cfg["vault_path"], cfg).unlock("wrong password here")
            raise AssertionError("wrong password accepted")
        except kpass.VaultError as exc:
            assert "wrong master password" in str(exc)
        blob = json.loads(Path(cfg["vault_path"]).read_text())
        raw = bytearray(base64.b64decode(blob["data"]))
        raw[0] ^= 1
        blob["data"] = base64.b64encode(bytes(raw)).decode()
        Path(cfg["vault_path"]).write_text(json.dumps(blob))
        try:
            kpass.Vault(cfg["vault_path"], cfg).unlock("correct horse battery")
            raise AssertionError("tampered vault accepted")
        except kpass.VaultError as exc:
            assert "integrity" in str(exc)


def test_totp_rfc_vectors():
    cfg = json.loads(json.dumps(kpass.DEFAULTS))
    secret = base64.b32encode(b"12345678901234567890").decode()
    cases = [(59, "94287082"), (1111111109, "07081804"), (1111111111, "14050471"),
             (1234567890, "89005924"), (2000000000, "69279037"), (20000000000, "65353130")]
    for at, expected in cases:
        code, left = kpass.totp_code(secret, cfg, at=at, digits=8)
        assert code == expected, (at, code, expected)
        assert 1 <= left <= 30
    code, _ = kpass.totp_code(secret.lower(), cfg, at=59)
    assert len(code) == 6 and code.isdigit()


def test_generator():
    with tempfile.TemporaryDirectory() as tmp:
        cfg = fast_cfg(tmp)
        pw, entropy = kpass.gen_password(cfg, length=24)
        assert len(pw) == 24
        assert entropy > 120
        assert any(c.islower() for c in pw)
        assert any(c.isupper() for c in pw)
        assert any(c.isdigit() for c in pw)
        assert not set(pw) & set("lI1O0")
        phrase, pentropy = kpass.gen_password(cfg, passphrase=True)
        assert len(phrase.split("-")) == cfg["generator"]["passphrase_words"]
        assert pentropy > 50
        seen = {kpass.gen_password(cfg)[0] for _ in range(50)}
        assert len(seen) == 50


def test_audit():
    with tempfile.TemporaryDirectory() as tmp:
        vault, cfg = make_vault(tmp)
        vault.add({"title": "Weak", "password": "password123"})
        vault.add({"title": "ReuseA", "password": "Shared!Pass12345"})
        vault.add({"title": "ReuseB", "password": "Shared!Pass12345"})
        vault.add({"title": "Strong", "password": "xK9!mQ2#vR8$pL4&zN7",
                   "totp_secret": base64.b32encode(b"12345678901234567890").decode()})
        rows = {title: issues for title, score, issues in kpass.audit(vault, cfg)}
        assert "Weak" in rows
        assert any("reused" in i for i in rows["ReuseA"])
        assert any("reused" in i for i in rows["ReuseB"])
        assert "Strong" not in rows
        score, issues = kpass.strength("password123", cfg)
        assert score < cfg["audit"]["min_score"]
        vault.lock()


def test_export_import_roundtrip():
    with tempfile.TemporaryDirectory() as tmp:
        vault, cfg = make_vault(tmp)
        vault.add({"title": "Bank", "username": "me", "password": "B4nk!Passw0rd2026",
                   "url": "https://bank.example", "notes": "main", "folder": "money",
                   "tags": ["a", "b"], "totp_secret": "JBSWY3DPEHPK3PXP"})
        csv_path = str(Path(tmp) / "out.csv")
        assert kpass.export_csv(vault, csv_path) == 1
        vault.lock()
        cfg2 = fast_cfg(tmp)
        cfg2["vault_path"] = str(Path(tmp) / "second.kpass")
        other = kpass.Vault(cfg2["vault_path"], cfg2)
        other.create("another master pass")
        assert kpass.import_csv(other, csv_path) == 1
        entry = other.find("Bank")
        assert entry["password"] == "B4nk!Passw0rd2026"
        assert entry["tags"] == ["a", "b"]
        assert entry["totp_secret"] == "JBSWY3DPEHPK3PXP"
        other.lock()


def test_auto_lock_and_backups():
    with tempfile.TemporaryDirectory() as tmp:
        vault, cfg = make_vault(tmp)
        cfg["auto_lock_seconds"] = 60
        vault.cfg = cfg
        vault.touch(at=1000.0)
        assert vault.check_auto_lock(at=1050.0) is False
        assert vault.check_auto_lock(at=1061.0) is True
        assert vault.locked and vault.key is None
        vault.unlock("correct horse battery")
        for i in range(4):
            vault.add({"title": f"E{i}", "password": "Some!Pass123456"})
        backups = list(Path(tmp).glob("vault.kpass.bak.*"))
        assert 1 <= len(backups) <= cfg["backup_keep"]
        vault.lock()


def test_change_master_and_keyfile():
    with tempfile.TemporaryDirectory() as tmp:
        cfg = fast_cfg(tmp)
        keyfile = Path(tmp) / "key.bin"
        keyfile.write_bytes(b"key material here")
        vault = kpass.Vault(cfg["vault_path"], cfg)
        vault.create("first master pass", str(keyfile))
        vault.add({"title": "Keeps", "password": "Keep!This123456"})
        vault.lock()
        try:
            kpass.Vault(cfg["vault_path"], cfg).unlock("first master pass")
            raise AssertionError("keyfile not enforced")
        except kpass.VaultError as exc:
            assert "keyfile" in str(exc)
        vault.unlock("first master pass", str(keyfile))
        vault.change_master("first master pass", "second master pass", str(keyfile))
        vault.lock()
        again = kpass.Vault(cfg["vault_path"], cfg).unlock("second master pass", str(keyfile))
        assert again.find("Keeps")["password"] == "Keep!This123456"
        again.lock()


def main():
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    failed = 0
    for test in tests:
        try:
            test()
            print(f"ok {test.__name__}")
        except Exception as exc:
            failed += 1
            print(f"FAIL {test.__name__}: {exc!r}")
    print(f"{len(tests) - failed}/{len(tests)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
