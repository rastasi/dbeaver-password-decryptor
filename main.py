# https://stackoverflow.com/questions/39928401/recover-db-password-stored-in-my-dbeaver-connection

import sys
import json
import argparse
import platform
from pathlib import Path
from Crypto.Cipher import AES

RESET  = "\033[0m"
BOLD   = "\033[1m"
DIM    = "\033[2m"
CYAN   = "\033[36m"
YELLOW = "\033[33m"
RED    = "\033[31m"

PASSWORD_DECRYPTION_KEY = bytes([186, 187, 74, 159, 119, 74, 184, 83, 201, 108, 45, 101, 61, 254, 84, 74])


def get_dbeaver_bases():
    home = Path.home()
    system = platform.system()
    if system == "Darwin":
        return [home / "Library" / "DBeaverData"]
    if system == "Windows":
        return [home / "AppData" / "Roaming" / "DBeaverData"]
    # Linux
    return [
        home / ".local" / "share" / "DBeaverData",
        home / ".local" / "share" / ".DBeaverData",
    ]


def find_credentials_file():
    for base in get_dbeaver_bases():
        if not base.exists():
            continue
        for workspace in sorted(base.glob("workspace*"), reverse=True):
            candidate = workspace / "General" / ".dbeaver" / "credentials-config.json"
            if candidate.exists():
                return candidate
    return None


def decrypt(filepath: Path):
    data = Path(filepath).read_bytes()
    decryptor = AES.new(PASSWORD_DECRYPTION_KEY, AES.MODE_CBC, data[:16])
    padded = decryptor.decrypt(data[16:])
    output = padded.rstrip(padded[-1:])
    return json.loads(output)


def print_credentials(data):
    print(f"\n{BOLD}[DBeaver Credentials]{RESET}\n")
    for conn_id, conn_data in data.items():
        if not isinstance(conn_data, dict):
            continue
        inner = conn_data.get("#connection", {})
        print(f"{CYAN}{BOLD}Connection:{RESET} {conn_id}")
        host = conn_data.get("host", "")
        port = conn_data.get("port", "")
        if host:
            location = f"{host}:{port}" if port else host
            print(f"  {YELLOW}{'host':<12}{RESET} {location}")
        for key, value in inner.items():
            if key.startswith("#"):
                continue
            print(f"  {YELLOW}{key:<12}{RESET} {value}")
        print()


def main():
    parser = argparse.ArgumentParser(
        description="Decrypt DBeaver saved credentials",
    )
    parser.add_argument(
        "file",
        nargs="?",
        help="Path to credentials-config.json (auto-detected if omitted)",
    )
    args = parser.parse_args()

    if args.file:
        filepath = Path(args.file)
        if not filepath.exists():
            print(f"{RED}Error: File not found: {filepath}{RESET}", file=sys.stderr)
            sys.exit(1)
    else:
        filepath = find_credentials_file()
        if filepath is None:
            print(f"{RED}Error: credentials-config.json not found in default locations.{RESET}", file=sys.stderr)
            print(f"{DIM}Tip: specify the path manually: python main.py /path/to/credentials-config.json{RESET}", file=sys.stderr)
            sys.exit(1)

    print(f"{DIM}File: {filepath}{RESET}")

    try:
        data = decrypt(filepath)
    except Exception as e:
        print(f"{RED}Error: decryption failed: {e}{RESET}", file=sys.stderr)
        sys.exit(1)

    print_credentials(data)


if __name__ == "__main__":
    main()
