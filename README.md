# killsis-pass

Local password manager. One encrypted vault file, no account, no cloud, no sync server phoning home. Python plus the `cryptography` library, builds to a Windows `.exe` through GitHub Actions.

I wanted something I can audit in one sitting: the whole thing is one file, `kpass.py`. Read it before you trust it with anything.

## Get the exe

Every push builds `killsis-pass.exe` on a Windows runner. Grab it from the Actions tab (artifact `killsis-pass-windows`) or from Releases when a version tag is cut. You do not need Python installed to run the exe.

Building it yourself on Windows: run `build.bat`. From source anywhere:

```
pip install -r requirements.txt
python kpass.py --help
```

## Use

```
kpass init
kpass add github --username killsis --generate --tags code,main --folder dev
kpass add mail --username me@example.com --totp JBSWY3DPEHPK3PXP
kpass list
kpass search git
kpass get github --copy
kpass totp mail
kpass gen --length 24
kpass gen --passphrase
kpass audit
kpass audit --hibp
kpass shell
```

`get` hides the password unless you pass `--show`. `--copy` puts it on the clipboard and clears it after the configured delay. `shell` keeps the vault unlocked in memory, copies without printing, and auto-locks after inactivity.

Entries carry title, username, password, URL, notes, folder, tags and an optional TOTP secret, so the 2FA codes live next to the login instead of in a separate app. `kpass totp <title>` prints the current code and how many seconds it has left.

Other commands: `edit`, `rm`, `export`, `import`, `passwd`, `status`. Export is an encrypted backup by default; `--csv` writes plaintext for moving to another manager, and that file is exactly as dangerous as it sounds. Import takes either form.

## How it protects the vault

- The vault is encrypted with AES-256-GCM under a random master key.
- The master key is wrapped with a key derived from your master password using Argon2id (scrypt if you switch it in config). Parameters live in the vault header, so old vaults keep opening after you tune the defaults.
- Optional keyfile: `kpass --keyfile key.bin init`. After that the vault will not open with the password alone. Lose the keyfile and the vault is gone, same as losing the password.
- GCM authentication means tampering with the file is detected instead of silently decrypting to garbage. Wrong password and tampered file get different, plain error messages.
- Writes are atomic (temp file, then replace) and the previous vault rotates into `vault.kpass.bak.1` and friends, count set in config.
- Changing the master password re-wraps the master key. Entries are not re-encrypted, so it is instant.
- Auto-lock wipes the in-memory key after the configured idle time in shell mode.
- The breach check is off unless you ask. When on, it uses the HaveIBeenPwned range API with k-anonymity: only the first five characters of the SHA-1 hash leave your machine, never the password.

Everything tunable sits in `config.json` (copy `config.example.json`): KDF cost, generator length and character classes, audit thresholds, clipboard clear delay, auto-lock time, backup count, TOTP digits and period. Nothing that matters is buried in the code.

## Honest limits

- This is a local vault. No sync, no browser extension, no autofill, no sharing. If you want those, use Bitwarden.
- Clipboard is clipboard. Other apps can read it while the password sits there; the auto-clear shrinks the window, it does not close it.
- Memory hygiene is best-effort. The key lives in a bytearray that gets wiped on lock, but Python copies strings around and I cannot promise every copy is gone. A machine that is already compromised wins.
- The exe is unsigned, so SmartScreen will complain the first time.
- No recovery. Forgotten master password plus no backup means the entries are gone. That is the point of encryption, but it cuts both ways, so keep an encrypted backup somewhere separate.
- CSV export is plaintext. Delete it after importing wherever it was going.

## Tests

```
python tests/test_kpass.py
```

Covers vault CRUD and search, wrong password, tamper detection, TOTP against the RFC 6238 test vectors, generator output, audit flagging weak and reused passwords, CSV roundtrip, auto-lock, backups, master password change and keyfile enforcement. CI runs them on Windows before building the exe.

## License

MIT. Use it, fork it, break it, tell me what you found.
