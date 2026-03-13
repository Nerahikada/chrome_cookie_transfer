# chrome-cookie-transfer

A Linux tool for migrating Google Chrome cookies between machines or profiles via export/import.

## Requirements

- Linux with GNOME Keyring (falls back to v10 key if unavailable)
- Python 3.10+

```
pip install secretstorage cryptography
```

## Usage

```bash
# List profiles
python chrome_cookie_transfer.py list-profiles

# Export
python chrome_cookie_transfer.py export cookies.json [--profile Default]

# Import
python chrome_cookie_transfer.py import cookies.json [--overwrite] [--persist-session]
```

### Options

| Option | Command | Description |
|---|---|---|
| `--db PATH` | export / import | Path to the Cookies SQLite database |
| `--profile NAME` | export / import | Profile name (e.g. `Profile 1`) |
| `--domain DOMAIN` | export | Filter by domain |
| `--overwrite` | import | Overwrite existing cookies |
| `--persist-session` | import | Convert session cookies to persistent |

## Notes

- Close Chrome before running — the Cookies database may be locked while Chrome is open.
- The exported JSON contains cookie values in plaintext. Handle it with care.
- On the destination machine, run the import before launching Chrome.
