from __future__ import annotations

import argparse
import json
import sys

from .auth import AccountManager


def main() -> None:
    parser = argparse.ArgumentParser(description="Manage Google Drive Multi-Account MCP credentials.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_list = sub.add_parser("list", help="List connected Google Drive accounts.")
    p_list.set_defaults(cmd="list")

    p_setup = sub.add_parser("setup", help="Install client_secret.json into ~/.gdrive-multi-mcp/")
    p_setup.add_argument("client_secret", help="Path to downloaded Desktop OAuth client_secret.json")

    p_add = sub.add_parser("add", help="Authenticate and register a Google Drive account via browser.")
    p_add.add_argument("alias", help="Short alias (e.g. gestor, mart, assessoria)")
    p_add.add_argument("--login-hint", default=None, help="Optional Google email hint for browser picker")
    p_add.add_argument("--client-secret", default=None, help="Optional path to client_secret.json")

    p_rm = sub.add_parser("remove", help="Remove a stored Google Drive account.")
    p_rm.add_argument("account", help="Alias or email to remove")

    args = parser.parse_args()
    mgr = AccountManager()

    if args.cmd == "list":
        print(json.dumps(mgr.list_accounts(), indent=2, ensure_ascii=False))
    elif args.cmd == "setup":
        dst = mgr.install_client_secret(args.client_secret)
        print(json.dumps({"installed_client_secret": str(dst)}, indent=2))
    elif args.cmd == "add":
        rec = mgr.authenticate_interactive(
            alias=args.alias,
            client_secret_path=args.client_secret,
            login_hint=args.login_hint,
            open_browser=True,
        )
        print(json.dumps(rec, indent=2, ensure_ascii=False))
    elif args.cmd == "remove":
        res = mgr.remove_account(args.account)
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        sys.exit(1)


if __name__ == "__main__":
    main()
