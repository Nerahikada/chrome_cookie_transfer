#!/usr/bin/env python3
"""
Linux Google Chrome cookie migration tool

Usage:
  Export: python chrome_cookie_transfer.py export cookies.json
  Import: python chrome_cookie_transfer.py import cookies.json

Requirements:
  pip install secretstorage cryptography
  Python 3.10+
"""

import argparse
import ast
import base64
import hashlib
import json
import shutil
import sqlite3
import tempfile
import time
from datetime import datetime
from pathlib import Path

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


CHROME_BASE_DIRS = [
    Path.home() / ".config/google-chrome",
    Path.home() / ".config/chromium",
    Path.home() / ".config/google-chrome-beta",
]

SALT = b"saltysalt"
IV = b" " * 16
KEYRING_LABELS = ("Chrome Safe Storage", "Chromium Safe Storage")

# os_crypt_linux.cc: PBKDF2-HMAC-SHA1("peanuts", "saltysalt", 1, 16)
K_V10 = bytes.fromhex("fd621fe5a2b402539dfa147ca9272778")
# os_crypt_linux.cc: Chrome 145 decryption fallback PBKDF2-HMAC-SHA1("", "saltysalt", 1, 16)
K_EMPTY = bytes.fromhex("d0d0ec9c7d77d43ac54187fa4818d17f")


def _pbkdf2(password: bytes) -> bytes:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA1(), length=16, salt=SALT, iterations=1, backend=default_backend())
    return kdf.derive(password)


def _aes_cbc_cipher(key: bytes) -> Cipher:
    return Cipher(algorithms.AES(key), modes.CBC(IV), backend=default_backend())


def _sha256(s: str) -> bytes:
    return hashlib.sha256(s.encode()).digest()


def _to_str(v) -> str:
    return v.decode("utf-8", errors="replace") if isinstance(v, (bytes, bytearray)) else (v or "")


def _read_json(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}


def _get_v11_key() -> bytes | None:
    """Retrieve the v11 encryption key from GNOME Keyring.
    Returns None if no Chrome/Chromium key is found (falls back to v10).
    Raises RuntimeError if the keyring is installed but inaccessible (DBus error, daemon not running, etc.).
    """
    try:
        import secretstorage
    except ImportError:
        print("Warning: secretstorage is not installed (pip install secretstorage). Using v10 key.")
        return None

    try:
        bus = secretstorage.dbus_init()
    except Exception as e:
        raise RuntimeError(
            f"Cannot connect to GNOME Keyring via DBus: {e}\n"
            "Make sure you are running inside a desktop session with the keyring daemon active.\n"
            "If you intentionally want to skip keyring, uninstall secretstorage."
        ) from e

    try:
        collections = list(secretstorage.get_all_collections(bus))
    except Exception:
        try:
            collections = [secretstorage.get_default_collection(bus)]
        except Exception as e:
            raise RuntimeError(
                f"Connected to DBus but cannot access keyring collections: {e}\n"
                "The keyring daemon may not be running or may be locked."
            ) from e

    # Collect all matching items first, then prefer "Chrome Safe Storage" over "Chromium Safe Storage"
    found: dict[str, bytes] = {}
    for collection in collections:
        try:
            if collection.is_locked():
                continue
        except Exception:
            continue
        # get_all_items() is a generator that may raise inside Item.__init__.
        # A try/except in the for-loop body won't catch it, so iterate manually.
        it = collection.get_all_items()
        while True:
            try:
                item = next(it)
            except StopIteration:
                break
            except Exception:
                continue
            try:
                label = item.get_label()
                if label in KEYRING_LABELS:
                    found.setdefault(label, item.get_secret())
            except Exception as e:
                print(f"Warning: Failed to read keyring item: {e}")
                continue
    for label in KEYRING_LABELS:
        if label in found:
            return _pbkdf2(found[label])

    print("Warning: 'Chrome Safe Storage' not found in Keyring. Using v10 key.")
    return None


def _aes_cbc_decrypt(key: bytes, data: bytes) -> bytes | None:
    if len(data) == 0 or len(data) % 16 != 0:
        return None
    dec = _aes_cbc_cipher(key).decryptor()
    pt = dec.update(data) + dec.finalize()
    pad = pt[-1]
    if 1 <= pad <= 16 and pt[-pad:] == bytes([pad] * pad):
        return pt[:-pad]
    return pt


def decrypt_value(encrypted: bytes, v11_key: bytes | None, host_key: str = "") -> bytes:
    """Decrypt a Chrome encrypted cookie value."""
    if not encrypted:
        return b""
    version = encrypted[:3]
    if version not in (b"v10", b"v11"):
        return encrypted  # unencrypted
    body = encrypted[3:]
    primary = K_V10 if version == b"v10" else v11_key
    pt = _aes_cbc_decrypt(primary, body) if primary is not None else None
    if pt is None:
        pt = _aes_cbc_decrypt(K_EMPTY, body)  # Chrome 145 fallback
    if pt is None:
        return body
    # sqlite_persistent_cookie_store.cc: strip the SHA256(host_key) prefix from plaintext
    if host_key and len(pt) >= 32:
        if pt[:32] == _sha256(host_key):
            pt = pt[32:]
    return pt


def encrypt_value(value: bytes | bytearray | str, v11_key: bytes | None, host_key: str = "") -> bytes:
    """Encrypt a cookie value for Chrome."""
    data: bytes = value.encode("utf-8") if isinstance(value, str) else bytes(value)
    # sqlite_persistent_cookie_store.cc: prepend SHA256(host_key) before encrypting
    if host_key:
        data = _sha256(host_key) + data
    pad = 16 - len(data) % 16
    data += bytes([pad] * pad)
    key = v11_key if v11_key is not None else K_V10
    enc = _aes_cbc_cipher(key).encryptor()
    return (b"v11" if v11_key is not None else b"v10") + enc.update(data) + enc.finalize()


def list_profiles() -> list[tuple[Path, str]]:
    active_times: dict[str, float] = {}
    results = []

    for base in CHROME_BASE_DIRS:
        local_state = _read_json(base / "Local State")
        for dir_name, info in local_state.get("profile", {}).get("info_cache", {}).items():
            t = info.get("active_time", 0)
            if t:
                active_times[str(base / dir_name)] = t

        if not base.exists():
            continue
        for entry in sorted(base.iterdir()):
            if not (entry / "Cookies").exists():
                continue
            prefs = _read_json(entry / "Preferences")
            display = prefs.get("profile", {}).get("name", entry.name)
            t = active_times.get(str(entry))
            last_used = datetime.fromtimestamp(t).strftime("%Y-%m-%d %H:%M") if t else "unknown"
            results.append((entry / "Cookies", f"{base.name}/{entry.name} ({display})  last used: {last_used}"))

    def _sort_key(item: tuple[Path, str]) -> float:
        t = active_times.get(str(item[0].parent))
        return t if t else 0.0
    results.sort(key=_sort_key, reverse=True)
    return results


def find_cookie_db(profile: str | None = None) -> Path:
    if profile and (".." in Path(profile).parts or Path(profile).is_absolute()):
        raise ValueError(f"Invalid profile name: {profile!r}")
    for base in CHROME_BASE_DIRS:
        if not base.exists():
            continue
        if profile:
            p = base / profile / "Cookies"
            if p.exists():
                return p
        else:
            p = base / "Default" / "Cookies"
            if p.exists():
                return p
            for entry in sorted(base.iterdir()):
                p = entry / "Cookies"
                if p.exists():
                    return p
    if profile:
        raise FileNotFoundError(f"Cookies not found for profile '{profile}'.")
    raise FileNotFoundError(f"Chrome Cookies file not found. Searched: {[str(p) for p in CHROME_BASE_DIRS]}")


def export_cookies(output_path: str, cookie_db: str | None = None, domain_filter: str | None = None, profile: str | None = None):
    db_path = Path(cookie_db) if cookie_db else find_cookie_db(profile)
    print(f"Cookie DB: {db_path}")
    v11_key = _get_v11_key()

    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tmp:
        tmp_path = Path(tmp.name)
    shutil.copy2(db_path, tmp_path)

    try:
        conn = sqlite3.connect(tmp_path)
        conn.text_factory = bytes  # receive BLOB columns as bytes
        conn.row_factory = sqlite3.Row
        query = "SELECT * FROM cookies"
        params: tuple = ()
        if domain_filter:
            escaped = domain_filter.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            query += " WHERE host_key LIKE ? ESCAPE '\\'"
            params = (f"%{escaped}%".encode(),)
        rows = conn.execute(query, params).fetchall()
        conn.close()
    finally:
        tmp_path.unlink(missing_ok=True)

    cookies = []
    errors = 0
    for row in rows:
        try:
            host_key = _to_str(row["host_key"])
            decrypted = decrypt_value(row["encrypted_value"], v11_key, host_key)
        except Exception:
            decrypted = b""
            errors += 1
        entry: dict = {"decrypted_value_b64": base64.b64encode(decrypted).decode()}
        for col in row.keys():
            if col == "encrypted_value":
                continue
            v = row[col]
            entry[col] = _to_str(v) if isinstance(v, (bytes, bytearray)) else v
        cookies.append(entry)

    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(cookies, f, ensure_ascii=False, indent=2)
    print(f"Exported {len(cookies)} cookies -> {output_path}")
    if errors:
        print(f"Warning: {errors} cookie(s) could not be decrypted.")


def import_cookies(input_path: str, cookie_db: str | None = None, overwrite: bool = False, profile: str | None = None, persist_session: bool = False):
    db_path = Path(cookie_db) if cookie_db else find_cookie_db(profile)
    if not db_path.exists():
        db_path.parent.mkdir(parents=True, exist_ok=True)
    print(f"Cookie DB: {db_path}")

    with open(input_path, encoding="utf-8") as f:
        cookies: list[dict] = json.load(f)

    v11_key = _get_v11_key()
    session_converted = inserted = skipped = 0
    conn = sqlite3.connect(db_path)
    try:
        cur = conn.cursor()

        schema_rows = cur.execute("PRAGMA table_info(cookies)").fetchall()
        if not schema_rows:
            raise RuntimeError("Cookies table not found. Launch Chrome once to initialize the database.")

        # PRAGMA table_info dflt_value contains SQL literals ("'foo'" or "0"); parse them
        def _parse_default(v):
            if v is None:
                return None
            try:
                return ast.literal_eval(str(v))
            except (ValueError, SyntaxError):
                return str(v)

        db_schema = [(row[1], row[2].upper(), _parse_default(row[4])) for row in schema_rows]
        db_defaults = {name: dflt for name, _, dflt in db_schema}
        col_types = {name: t for name, t, _ in db_schema}

        def _col_val(c, col):
            if col in c:
                return c[col]
            d = db_defaults.get(col)
            if d is not None:
                return d
            t = col_types.get(col, "INTEGER")
            if any(k in t for k in ("TEXT", "CHAR", "CLOB")):
                return ""
            return b"" if "BLOB" in t else 0

        insert_cols = [name for name, _, _ in db_schema if name not in ("value", "encrypted_value")]
        all_cols = insert_cols + ["value", "encrypted_value"]
        conflict = "REPLACE" if overwrite else "IGNORE"
        sql = (f"INSERT OR {conflict} INTO cookies ({', '.join(all_cols)}) VALUES ({', '.join(['?'] * len(all_cols))})")

        EPOCH_DELTA_US = 11_644_473_600_000_000  # microseconds between 1601-01-01 and 1970-01-01
        one_year = int(time.time() * 1_000_000) + EPOCH_DELTA_US + 365 * 24 * 3600 * 1_000_000

        for c in cookies:
            if persist_session and not c.get("is_persistent", 1):
                c = dict(c)
                c["is_persistent"] = 1
                c["has_expires"] = 1
                if not c.get("expires_utc"):
                    c["expires_utc"] = one_year
                session_converted += 1

            raw = base64.b64decode(c["decrypted_value_b64"]) if "decrypted_value_b64" in c else (c.get("decrypted_value") or "").encode()
            encrypted = encrypt_value(raw, v11_key, c.get("host_key", ""))
            row = tuple(_col_val(c, col) for col in insert_cols) + ("", encrypted)

            before = conn.total_changes
            cur.execute(sql, row)
            if conn.total_changes > before:
                inserted += 1
            else:
                skipped += 1

        conn.commit()
    finally:
        conn.close()

    print(f"Import complete: {inserted} added / {skipped} skipped")
    if session_converted:
        print(f"  {session_converted} session cookie(s) converted to persistent.")
    elif not persist_session:
        n = sum(1 for c in cookies if not c.get("is_persistent", 1))
        if n:
            print(f"  Note: {n} session cookie(s) will be deleted by Chrome on startup (use --persist-session to keep them).")


def main():
    parser = argparse.ArgumentParser(description="Linux Google Chrome cookie migration tool")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("list-profiles", help="List available profiles")

    exp = sub.add_parser("export", help="Export cookies to JSON")
    exp.add_argument("output", help="Output JSON file path")
    exp.add_argument("--db", help="Cookies DB path")
    exp.add_argument("--profile", help='Profile name (e.g. "Default")')
    exp.add_argument("--domain", help="Domain filter (e.g. google.com)")

    imp = sub.add_parser("import", help="Import cookies from JSON")
    imp.add_argument("input", help="Input JSON file path")
    imp.add_argument("--db", help="Cookies DB path")
    imp.add_argument("--profile", help='Profile name (e.g. "Default")')
    imp.add_argument("--overwrite", action="store_true", help="Overwrite existing cookies")
    imp.add_argument("--persist-session", action="store_true", help="Convert session cookies to persistent")

    args = parser.parse_args()
    if args.command == "list-profiles":
        profiles = list_profiles()
        if not profiles:
            print("No profiles found.")
        for _, label in profiles:
            print(label)
    elif args.command == "export":
        export_cookies(args.output, cookie_db=args.db, domain_filter=args.domain, profile=args.profile)
    elif args.command == "import":
        import_cookies(args.input, cookie_db=args.db, overwrite=args.overwrite, profile=args.profile, persist_session=args.persist_session)


if __name__ == "__main__":
    main()
