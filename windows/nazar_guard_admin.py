"""Administrator CLI for managing Nazar Guard Windows Protection Service.

Run from an elevated (Administrator) PowerShell or Command Prompt.
"""

from __future__ import annotations

import argparse
import ctypes
import json
import sys
from pathlib import Path

from service.blocklist_engine import (
    load_json,
    normalize_keyword,
    normalize_manual_domain,
    read_list_file,
    write_text_atomic,
)

DATA_DIR = Path(r"C:\ProgramData\NazarGuard")
CONFIG_DIR = DATA_DIR / "config"
MANUAL_PATH = CONFIG_DIR / "manual_domains.txt"
KEYWORDS_PATH = CONFIG_DIR / "keywords.txt"
ALLOWLIST_PATH = CONFIG_DIR / "allowlist.txt"
STATE_PATH = DATA_DIR / "state.json"


def require_admin() -> None:
    try:
        is_admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
    except AttributeError:
        is_admin = False
    if not is_admin:
        print("ERROR: Administrator privileges are required for this command.", file=sys.stderr)
        sys.exit(1)


def update_list(path: Path, value: str, remove: bool = False) -> None:
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines() if path.exists() else []
    existing = [ln.strip() for ln in lines if ln.strip() and not ln.strip().startswith("#")]
    if remove:
        new_lines = [ln for ln in lines if ln.strip().lower() != value.lower()]
        if len(new_lines) == len(lines):
            print(f"Not found: {value}")
            return
        write_text_atomic(path, "\n".join(new_lines) + "\n")
        print(f"Removed: {value}")
    else:
        if any(e.lower() == value.lower() for e in existing):
            print(f"Already present: {value}")
            return
        lines.append(value)
        write_text_atomic(path, "\n".join(lines) + "\n")
        print(f"Added: {value}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Nazar Guard Windows Administrator CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("status", help="Show service state and rule counts")
    sub.add_parser("update-now", help="Download enabled lists and apply rules immediately")

    p_add_d = sub.add_parser("add-domain", help="Add a domain to manual_domains.txt")
    p_add_d.add_argument("domain")
    p_rm_d = sub.add_parser("remove-domain", help="Remove a domain from manual_domains.txt")
    p_rm_d.add_argument("domain")

    p_add_k = sub.add_parser("add-keyword", help="Add a URL keyword to keywords.txt")
    p_add_k.add_argument("keyword")
    p_rm_k = sub.add_parser("remove-keyword", help="Remove a URL keyword from keywords.txt")
    p_rm_k.add_argument("keyword")

    p_allow = sub.add_parser("allow-domain", help="Add a domain to emergency allowlist.txt")
    p_allow.add_argument("domain")

    args = parser.parse_args()

    if args.cmd == "status":
        state = load_json(STATE_PATH, {})
        print(json.dumps({
            "last_reconcile_utc": state.get("last_reconcile_utc", "never"),
            "managed_hosts_domains": state.get("managed_hosts_domains", 0),
            "manual_domains": len(read_list_file(MANUAL_PATH)),
            "keywords": len(read_list_file(KEYWORDS_PATH)),
            "allowlist": len(read_list_file(ALLOWLIST_PATH)),
            "lists": state.get("lists", {}),
        }, indent=2))
        return

    require_admin()

    if args.cmd == "update-now":
        from service.nazar_guard_service import configure_logging, run_enforcement_cycle
        logger = configure_logging()
        run_enforcement_cycle(logger, force_download=True)
        print("Enforcement cycle completed.")
    elif args.cmd == "add-domain":
        update_list(MANUAL_PATH, normalize_manual_domain(args.domain), remove=False)
    elif args.cmd == "remove-domain":
        update_list(MANUAL_PATH, normalize_manual_domain(args.domain), remove=True)
    elif args.cmd == "add-keyword":
        update_list(KEYWORDS_PATH, normalize_keyword(args.keyword), remove=False)
    elif args.cmd == "remove-keyword":
        update_list(KEYWORDS_PATH, normalize_keyword(args.keyword), remove=True)
    elif args.cmd == "allow-domain":
        update_list(ALLOWLIST_PATH, normalize_manual_domain(args.domain), remove=False)


if __name__ == "__main__":
    main()
