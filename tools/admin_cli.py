"""Administrative CLI for Kiosk Maintenance Mode.

Run by a Windows Administrator (from an elevated terminal, WinRM, SSH or a
management agent) to provision dedicated maintenance credentials, manage
``config.json``, verify the tamper-evident audit chain and check installation
health — without touching the kiosk shell or storing plaintext secrets.

Examples::

    python -m tools.admin_cli config init --allow-account ".\\KioskUser"
    python -m tools.admin_cli user add admin --role admin
    python -m tools.admin_cli user list
    python -m tools.admin_cli audit verify
    python -m tools.admin_cli doctor
"""

from __future__ import annotations

import argparse
import getpass
import json
import sys
from dataclasses import replace
from pathlib import Path

if __package__ in (None, ""):  # pragma: no cover - direct script execution
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from audit.audit_logger import verify_chain
from authentication.credential_store import Argon2Params, CredentialStore
from core import paths
from core.config import AppConfig, ServiceConfig, load_config, save_config
from core.exceptions import ConfigError, CredentialStoreError, MaintenanceError
from core.models import Role
from core.version import VERSION
from core.win32_utils import (
    PRIVILEGED_SIDS,
    audit_path_permissions,
    harden_path,
    secure_data_directory,
)
from service.catalog import build_builtin_registry, load_extra_commands


def _resolve_paths(args: argparse.Namespace) -> tuple[Path, Path]:
    data_dir = Path(args.data_dir) if args.data_dir else paths.base_dir()
    config_file = Path(args.config) if args.config else data_dir / "config.json"
    return data_dir, config_file


def _read_password(*, confirm: bool, from_stdin: bool, prompt: str = "Password: ") -> str:
    if from_stdin:
        secret = sys.stdin.readline().rstrip("\r\n")
        if not secret:
            raise CredentialStoreError("no password received on standard input")
        return secret
    first = getpass.getpass(prompt)
    if confirm:
        second = getpass.getpass("Confirm password: ")
        if first != second:
            raise CredentialStoreError("passwords do not match")
    return first


def _open_store(data_dir: Path, config: AppConfig) -> CredentialStore:
    problems = secure_data_directory(data_dir)
    if problems:
        raise ConfigError("data directory permissions are unsafe: " + "; ".join(problems))
    return CredentialStore(data_dir / "credentials.json", Argon2Params.from_config(config.auth))


def _audit_files(log_dir: Path, config: AppConfig) -> tuple[list[Path], bool]:
    main_file = log_dir / config.audit.log_file
    ordered: list[Path] = []
    for index in range(config.audit.backup_count, 0, -1):
        candidate = Path(f"{main_file}.{index}")
        if candidate.exists():
            ordered.append(candidate)
    if main_file.exists():
        ordered.append(main_file)
    oldest_slot_full = (
        config.audit.backup_count == 0 or Path(f"{main_file}.{config.audit.backup_count}").exists()
    )
    return ordered, not oldest_slot_full


# --------------------------------------------------------------------------- #
# User commands
# --------------------------------------------------------------------------- #
def _cmd_user_list(args: argparse.Namespace) -> int:
    data_dir, config_file = _resolve_paths(args)
    config = load_config(config_file)
    store = CredentialStore(data_dir / "credentials.json", Argon2Params.from_config(config.auth))
    users = store.list_users()
    if not users:
        print("No maintenance users configured.")
        return 0
    print(f"{'USERNAME':<20} {'ROLE':<10} {'STATUS':<10} {'UPDATED'}")
    for record in users:
        status = "disabled" if record.disabled else "enabled"
        print(f"{record.username:<20} {record.role.value:<10} {status:<10} {record.updated_at}")
    return 0


def _cmd_user_add(args: argparse.Namespace) -> int:
    data_dir, config_file = _resolve_paths(args)
    config = load_config(config_file)
    store = _open_store(data_dir, config)
    role = Role.parse(args.role)
    secret = _read_password(confirm=not args.password_stdin, from_stdin=args.password_stdin)
    record = store.add_user(args.username, secret, role)
    print(f"Created user {record.username!r} with role {record.role.value!r}.")
    return 0


def _cmd_user_password(args: argparse.Namespace) -> int:
    data_dir, config_file = _resolve_paths(args)
    config = load_config(config_file)
    store = _open_store(data_dir, config)
    secret = _read_password(confirm=not args.password_stdin, from_stdin=args.password_stdin)
    record = store.set_password(args.username, secret)
    print(f"Updated password for {record.username!r}.")
    return 0


def _cmd_user_role(args: argparse.Namespace) -> int:
    data_dir, config_file = _resolve_paths(args)
    config = load_config(config_file)
    store = _open_store(data_dir, config)
    role = Role.parse(args.role)
    record = store.set_role(args.username, role)
    print(f"Updated {record.username!r} role to {record.role.value!r}.")
    return 0


def _cmd_user_status(args: argparse.Namespace, *, disabled: bool) -> int:
    data_dir, config_file = _resolve_paths(args)
    config = load_config(config_file)
    store = _open_store(data_dir, config)
    record = store.set_disabled(args.username, disabled)
    state = "disabled" if record.disabled else "enabled"
    print(f"User {record.username!r} is now {state}.")
    return 0


def _cmd_user_remove(args: argparse.Namespace) -> int:
    data_dir, config_file = _resolve_paths(args)
    config = load_config(config_file)
    store = _open_store(data_dir, config)
    store.remove_user(args.username)
    print(f"Removed user {args.username.strip().lower()!r}.")
    return 0


def _cmd_user_verify(args: argparse.Namespace) -> int:
    data_dir, config_file = _resolve_paths(args)
    config = load_config(config_file)
    store = CredentialStore(data_dir / "credentials.json", Argon2Params.from_config(config.auth))
    secret = _read_password(confirm=False, from_stdin=args.password_stdin)
    if store.verify(args.username, secret.encode("utf-8")):
        print("Credentials verified.")
        return 0
    print("Verification failed.", file=sys.stderr)
    return 1


# --------------------------------------------------------------------------- #
# Configuration commands
# --------------------------------------------------------------------------- #
def _write_hardened_config(config: AppConfig, data_dir: Path, config_file: Path) -> None:
    problems = secure_data_directory(data_dir)
    if problems:
        raise ConfigError("data directory permissions are unsafe: " + "; ".join(problems))
    config_file.parent.mkdir(parents=True, exist_ok=True)
    save_config(config, config_file)
    harden_path(config_file)


def _cmd_config_init(args: argparse.Namespace) -> int:
    data_dir, config_file = _resolve_paths(args)
    if config_file.exists() and not args.force:
        raise ConfigError(f"{config_file} already exists (pass --force to overwrite)")
    accounts = tuple(dict.fromkeys(args.allow_account or ()))
    config = AppConfig(service=replace(ServiceConfig(), allowed_accounts=accounts))
    # Validate round-trip through schema checks (e.g. account name regex).
    config = AppConfig.from_dict(config.to_dict())
    _write_hardened_config(config, data_dir, config_file)
    print(f"Wrote hardened configuration to {config_file}")
    return 0


def _cmd_config_validate(args: argparse.Namespace) -> int:
    _data_dir, config_file = _resolve_paths(args)
    if not config_file.exists():
        print(f"Configuration file {config_file} does not exist (built-in defaults apply).")
        return 0
    load_config(config_file)
    problems = audit_path_permissions(config_file, PRIVILEGED_SIDS, check_read=False)
    if problems:
        print(f"Configuration syntax OK, but permissions are unsafe: {'; '.join(problems)}", file=sys.stderr)
        return 1
    print(f"Configuration {config_file} is valid and properly protected.")
    return 0


def _cmd_config_show(args: argparse.Namespace) -> int:
    _data_dir, config_file = _resolve_paths(args)
    config = load_config(config_file)
    print(json.dumps(config.to_dict(), indent=2, sort_keys=True))
    return 0


def _cmd_config_account(args: argparse.Namespace, *, add: bool) -> int:
    data_dir, config_file = _resolve_paths(args)
    config = load_config(config_file)
    existing = list(config.service.allowed_accounts)
    if add:
        if args.account not in existing:
            existing.append(args.account)
    else:
        existing = [item for item in existing if item.lower() != args.account.lower()]
    updated = config.with_overrides(service=replace(config.service, allowed_accounts=tuple(existing)))
    updated = AppConfig.from_dict(updated.to_dict())
    _write_hardened_config(updated, data_dir, config_file)
    print(f"Allowed pipe accounts: {', '.join(updated.service.allowed_accounts) or '(none)'}")
    return 0


# --------------------------------------------------------------------------- #
# Audit & health commands
# --------------------------------------------------------------------------- #
def _cmd_audit_verify(args: argparse.Namespace) -> int:
    data_dir, config_file = _resolve_paths(args)
    config = load_config(config_file)
    files, require_genesis = _audit_files(data_dir / "logs", config)
    if not files:
        print("No audit log files present yet.")
        return 0
    result = verify_chain(files, require_genesis=require_genesis)
    if result.ok:
        print(f"Audit chain OK ({result.records} record(s) across {len(files)} file(s)).")
        return 0
    location = f" (line {result.first_bad_line})" if result.first_bad_line else ""
    print(
        f"Audit chain BROKEN after {result.records} valid record(s){location}: {result.reason}",
        file=sys.stderr,
    )
    return 1


def _cmd_audit_tail(args: argparse.Namespace) -> int:
    data_dir, config_file = _resolve_paths(args)
    config = load_config(config_file)
    main_file = data_dir / "logs" / config.audit.log_file
    if not main_file.exists():
        print("No audit log file found.")
        return 0
    lines = main_file.read_text(encoding="utf-8").splitlines()
    count = max(1, int(args.lines))
    for line in lines[-count:]:
        print(line)
    return 0


def _cmd_doctor(args: argparse.Namespace) -> int:
    data_dir, config_file = _resolve_paths(args)
    issues: list[str] = []
    notes: list[str] = []

    if data_dir.exists():
        dir_problems = audit_path_permissions(data_dir, PRIVILEGED_SIDS, check_read=False)
        if dir_problems:
            issues.append(f"data directory {data_dir}: {'; '.join(dir_problems)}")
        else:
            notes.append(f"data directory {data_dir}: permissions OK")
    else:
        issues.append(f"data directory {data_dir} has not been initialised")

    config = AppConfig()
    try:
        config = load_config(config_file)
        if config_file.exists():
            cfg_problems = audit_path_permissions(config_file, PRIVILEGED_SIDS, check_read=False)
            if cfg_problems:
                issues.append(f"config {config_file}: {'; '.join(cfg_problems)}")
            else:
                notes.append(f"config {config_file}: valid and protected")
        else:
            notes.append("config: using built-in defaults (no config.json)")
    except ConfigError as exc:
        issues.append(f"config: {exc.message}")

    if not config.service.allowed_accounts:
        issues.append("service.allowed_accounts is empty (kiosk session cannot open the named pipe)")
    else:
        notes.append(f"allowed accounts: {', '.join(config.service.allowed_accounts)}")

    cred_path = data_dir / "credentials.json"
    if not cred_path.exists():
        issues.append(f"credential store {cred_path} is missing (no operator can sign in)")
    else:
        try:
            store = CredentialStore(cred_path, Argon2Params.from_config(config.auth))
            users = store.list_users()
            enabled_admins = [u for u in users if u.role is Role.ADMIN and not u.disabled]
            if not enabled_admins:
                issues.append("credential store has no enabled 'admin' account")
            else:
                notes.append(
                    f"credential store: {len(users)} user(s), {len(enabled_admins)} enabled admin(s)"
                )
        except CredentialStoreError as exc:
            issues.append(f"credential store: {exc.message}")

    if config.command.extra_commands_file:
        try:
            registry = build_builtin_registry()
            added = load_extra_commands(config.command.extra_commands_file, registry)
            notes.append(f"extra commands: {added} loaded and validated")
        except ConfigError as exc:
            issues.append(f"extra commands: {exc.message}")

    audit_files, require_genesis = _audit_files(data_dir / "logs", config)
    if audit_files:
        chain = verify_chain(audit_files, require_genesis=require_genesis)
        if chain.ok:
            notes.append(f"audit chain: OK ({chain.records} record(s))")
        else:
            issues.append(f"audit chain broken: {chain.reason}")
    else:
        notes.append("audit chain: no log files yet")

    for note in notes:
        print(f"[OK]   {note}")
    for issue in issues:
        print(f"[WARN] {issue}", file=sys.stderr)
    return 1 if issues else 0


# --------------------------------------------------------------------------- #
# Parser
# --------------------------------------------------------------------------- #
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="kiosk-maintenance-admin", description=__doc__)
    parser.add_argument("--data-dir", type=Path, default=None, help="override data directory")
    parser.add_argument("--config", type=Path, default=None, help="override config.json path")
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    sub = parser.add_subparsers(dest="group", required=True)

    # user
    user_parser = sub.add_parser("user", help="manage dedicated maintenance credentials")
    user_sub = user_parser.add_subparsers(dest="action", required=True)

    p_list = user_sub.add_parser("list", help="list configured maintenance accounts")
    p_list.set_defaults(func=_cmd_user_list)

    p_add = user_sub.add_parser("add", help="create a maintenance account")
    p_add.add_argument("username")
    p_add.add_argument("--role", choices=("admin", "operator"), default="admin")
    p_add.add_argument("--password-stdin", action="store_true", help="read password from stdin")
    p_add.set_defaults(func=_cmd_user_add)

    p_pw = user_sub.add_parser("password", help="change an account's password")
    p_pw.add_argument("username")
    p_pw.add_argument("--password-stdin", action="store_true", help="read password from stdin")
    p_pw.set_defaults(func=_cmd_user_password)

    p_role = user_sub.add_parser("role", help="change an account's role")
    p_role.add_argument("username")
    p_role.add_argument("--role", choices=("admin", "operator"), required=True)
    p_role.set_defaults(func=_cmd_user_role)

    p_en = user_sub.add_parser("enable", help="re-enable a disabled account")
    p_en.add_argument("username")
    p_en.set_defaults(func=lambda a: _cmd_user_status(a, disabled=False))

    p_dis = user_sub.add_parser("disable", help="disable an account without deleting it")
    p_dis.add_argument("username")
    p_dis.set_defaults(func=lambda a: _cmd_user_status(a, disabled=True))

    p_rm = user_sub.add_parser("remove", help="delete an account")
    p_rm.add_argument("username")
    p_rm.set_defaults(func=_cmd_user_remove)

    p_ver = user_sub.add_parser("verify", help="verify an account's password offline")
    p_ver.add_argument("username")
    p_ver.add_argument("--password-stdin", action="store_true", help="read password from stdin")
    p_ver.set_defaults(func=_cmd_user_verify)

    # config
    cfg_parser = sub.add_parser("config", help="initialise, inspect or update config.json")
    cfg_sub = cfg_parser.add_subparsers(dest="action", required=True)

    c_init = cfg_sub.add_parser("init", help="write a hardened default config.json")
    c_init.add_argument("--force", action="store_true", help="overwrite an existing config.json")
    c_init.add_argument(
        "--allow-account",
        action="append",
        default=[],
        help="Windows kiosk account allowed to connect to the named pipe (repeatable)",
    )
    c_init.set_defaults(func=_cmd_config_init)

    c_val = cfg_sub.add_parser("validate", help="validate config.json schema and permissions")
    c_val.set_defaults(func=_cmd_config_validate)

    c_show = cfg_sub.add_parser("show", help="print the effective configuration as JSON")
    c_show.set_defaults(func=_cmd_config_show)

    c_allow = cfg_sub.add_parser("allow-account", help="grant pipe access to a kiosk Windows account")
    c_allow.add_argument("account")
    c_allow.set_defaults(func=lambda a: _cmd_config_account(a, add=True))

    c_disallow = cfg_sub.add_parser("disallow-account", help="revoke pipe access from a Windows account")
    c_disallow.add_argument("account")
    c_disallow.set_defaults(func=lambda a: _cmd_config_account(a, add=False))

    # audit
    aud_parser = sub.add_parser("audit", help="inspect and verify the hash-chained audit log")
    aud_sub = aud_parser.add_subparsers(dest="action", required=True)

    a_ver = aud_sub.add_parser("verify", help="verify the cryptographic hash chain of audit logs")
    a_ver.set_defaults(func=_cmd_audit_verify)

    a_tail = aud_sub.add_parser("tail", help="print recent records from the active audit log")
    a_tail.add_argument("-n", "--lines", type=int, default=20)
    a_tail.set_defaults(func=_cmd_audit_tail)

    # doctor
    doc_parser = sub.add_parser("doctor", help="check directory ACLs, config, credentials and audit chain")
    doc_parser.set_defaults(func=_cmd_doctor)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return int(args.func(args))
    except MaintenanceError as exc:
        print(f"error ({exc.code.value}): {exc.message}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\naborted.", file=sys.stderr)
        return 130


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
