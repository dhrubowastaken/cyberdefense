#!/usr/bin/env python3
"""
CyberDefense CLI Provisioning & DB Management Utility
=====================================================
Only CLI location permitted to create Business IDs/secrets or wipe cyberdefense.db.
Also creates/rotates SOC Admin accounts with high-entropy salted PBKDF2 hashes.

Usage:
    uv run generate_credentials.py
    uv run generate_credentials.py --admin <user> --business <biz_id> --business-name "My Business"
    uv run generate_credentials.py --wipe-db --yes
"""

import argparse
from pathlib import Path
import secrets
import string
import sys

SRC_DIR = Path(__file__).resolve().parent / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from cyberdefense.auth import auth_store
from cyberdefense.config import settings


def generate_strong_password(length: int = 18) -> str:
    """Generate a high-entropy readable password meeting strict SOC strength policy."""
    symbols = "!@#$%^&*-_=+"
    alphabet = string.ascii_letters + string.digits + symbols
    while True:
        candidate = "".join(secrets.choice(alphabet) for _ in range(length))
        if (
            any(c.islower() for c in candidate)
            and any(c.isupper() for c in candidate)
            and any(c.isdigit() for c in candidate)
            and any(c in symbols for c in candidate)
        ):
            return candidate


def generate_business_secret(prefix: str = "biz") -> str:
    """Generate a URL-safe high-entropy secret (>= 36 chars) for business client auth."""
    return f"{prefix}-{secrets.token_urlsafe(24)}"


def wipe_databases(confirm: bool = False) -> bool:
    """Wipe all rows/files for CyberDefense auth DB cleanly."""
    if not confirm:
        ans = input("  Confirm wiping cyberdefense.db? [y/N]: ").strip().lower()
        if ans not in ("y", "yes"):
            print("  Aborted DB wipe.")
            return False

    db_file = Path(settings.data.db_path)
    if db_file.exists():
        try:
            db_file.unlink()
        except PermissionError:
            # If another process holds an open handle, wipe all SQL tables directly.
            auth_store.reset_for_tests()
            print(f"  [WIPED] Reset all tables inside locked database {db_file}")
            return True
    auth_store.init_db()
    print(f"  [WIPED] Reset empty database at {db_file}")
    return True


def main() -> None:
    parser = argparse.ArgumentParser(description="Provision Business IDs & SOC Admin accounts in cyberdefense.db")
    parser.add_argument("--admin", default="", help="Admin username to create or rotate password for")
    parser.add_argument("--display-name", default="", help="Admin display name")
    parser.add_argument("--business", default="", help="Business ID slug to create or rotate secret for")
    parser.add_argument("--business-name", default="", help="Business display name")
    parser.add_argument("--wipe-db", action="store_true", help="Wipe cyberdefense.db cleanly before provisioning")
    parser.add_argument("--yes", action="store_true", help="Skip interactive confirmation on --wipe-db")
    parser.add_argument("--dry-run", action="store_true", help="Generate and print credentials without saving to SQLite")
    args = parser.parse_args()

    if args.wipe_db:
        if not wipe_databases(confirm=args.yes):
            return
        if not args.admin and not args.business:
            return

    # Non-interactive CLI mode
    if args.admin or args.business:
        admin_user = args.admin.strip().lower()
        biz_id = args.business.strip().lower()
        print("\n" + "=" * 68)
        print("  CYBERDEFENSE // PROVISIONED CREDENTIALS")
        print("=" * 68)
        if admin_user:
            pw = generate_strong_password()
            if not args.dry_run:
                res = auth_store.set_admin_password(admin_user, pw, display_name=args.display_name)
                state = "UPDATED" if res["updated"] else "CREATED"
                print(f"  [DB {state}] Admin Username : {admin_user}")
                print(f"               Admin Password : {pw}")
            else:
                print(f"  [DRY-RUN]    Admin Username : {admin_user}")
                print(f"               Admin Password : {pw}")
        if biz_id:
            sec = generate_business_secret(biz_id)
            if not args.dry_run:
                res = auth_store.set_business_secret(
                    biz_id,
                    sec,
                    name=args.business_name,
                    owner_admin_username=admin_user or None,
                )
                state = "UPDATED" if res["updated"] else "CREATED"
                print(f"  [DB {state}] Business ID    : {biz_id}")
                print(f"               Business Secret: {sec}")
                if admin_user:
                    print(f"               Linked Admin   : {admin_user} -> {biz_id}")
            else:
                print(f"  [DRY-RUN]    Business ID    : {biz_id}")
                print(f"               Business Secret: {sec}")
        print("=" * 68 + "\n")
        return

    # Interactive mode
    admins = auth_store.list_admins()
    businesses = auth_store.list_businesses()
    print("\n" + "=" * 68)
    print("  CYBERDEFENSE // CLI CREDENTIAL PROVISIONING")
    print("=" * 68)
    print(f"  Database: {settings.data.db_path}")
    print(f"  Current provisioned: {len(businesses)} business(es), {len(admins)} admin(s)")
    if not sys.stdin.isatty():
        print("  Use --admin <user> --business <biz_id> [--business-name NAME] [--wipe-db --yes]")
        print("=" * 68 + "\n")
        return

    print("  Note: Business IDs can ONLY be created via this script.")
    admin_input = input("  Admin username to create/rotate (blank to skip): ").strip().lower()
    display_input = input("  Admin display name (blank for username): ").strip() if admin_input else ""
    biz_input = input("  Business ID to create/rotate (blank to skip): ").strip().lower()
    biz_name_input = input("  Business display name (blank for ID): ").strip() if biz_input else ""

    if not admin_input and not biz_input:
        print("  No changes requested.")
        return

    print("\n" + "=" * 68)
    if admin_input:
        admin_pw = generate_strong_password()
        res = auth_store.set_admin_password(admin_input, admin_pw, display_name=display_input)
        print(f"  Admin {'rotated' if res['updated'] else 'created'}: {admin_input}")
        print(f"  Admin Password: {admin_pw}")
    if biz_input:
        biz_sec = generate_business_secret(biz_input)
        res = auth_store.set_business_secret(
            biz_input,
            biz_sec,
            name=biz_name_input,
            owner_admin_username=admin_input or None,
        )
        print(f"  Business {'rotated' if res['updated'] else 'created'}: {biz_input}")
        print(f"  Business Secret: {biz_sec}")
        if admin_input:
            print(f"  Linked access: {admin_input} -> {biz_input}")
    print("=" * 68 + "\n")


if __name__ == "__main__":
    main()
