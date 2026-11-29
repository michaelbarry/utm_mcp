#!/usr/bin/env python3
"""Manage MCP server entries in the Claude Desktop configuration file.

Supports merging new server definitions into, and removing existing servers from,
~/Library/Application Support/Claude/claude_desktop_config.json.

Exit codes:
    0 - Success
    1 - Error (file not found, bad JSON, write failure)
    2 - Conflict (key already exists, use --force to overwrite)

Usage:
    # Merge with mcpServers wrapper
    python manage_claude_config.py merge '{"mcpServers": {"myserver": {"command": "..."}}}'

    # Merge bare server entries (wrapper inferred)
    python manage_claude_config.py merge '{"myserver": {"command": "...", "args": [...]}}'

    # Merge with force overwrite
    python manage_claude_config.py merge --force '{"myserver": {"command": "..."}}'

    # Remove one or more servers
    python manage_claude_config.py remove myserver otherserver
"""

import argparse
import json
import os
import shutil
import sys
from datetime import datetime


# Default config path for Claude Desktop on macOS
CONFIG_PATH = os.path.expanduser(
    "~/Library/Application Support/Claude/claude_desktop_config.json"
)


def load_config(path):
    """Load and parse the Claude Desktop config file.

    Parameters
    ----------
    path : str
        Absolute path to the config JSON file.

    Returns
    -------
    dict
        Parsed config dictionary.

    Raises
    ------
    SystemExit
        If the file is missing or contains invalid JSON (exit code 1).
    """
    if not os.path.exists(path):
        print(f"ERROR: Config file not found: {path}", file=sys.stderr)
        sys.exit(1)

    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except json.JSONDecodeError as e:
        print(f"ERROR: Invalid JSON in config file: {e}", file=sys.stderr)
        sys.exit(1)
    except OSError as e:
        print(f"ERROR: Could not read config file: {e}", file=sys.stderr)
        sys.exit(1)


def save_config(path, config):
    """Write the config dictionary back to disk as formatted JSON.

    Parameters
    ----------
    path : str
        Absolute path to the config JSON file.
    config : dict
        Config dictionary to serialize.

    Raises
    ------
    SystemExit
        If writing fails (exit code 1).
    """
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(config, f, indent=2)
            # Ensure trailing newline for POSIX compliance
            f.write("\n")
    except OSError as e:
        print(f"ERROR: Could not write config file: {e}", file=sys.stderr)
        sys.exit(1)


def create_backup(path):
    """Create a timestamped backup of the config file.

    Backup is written to <path>.backup.<YYYYMMDD_HHMMSS>.

    Parameters
    ----------
    path : str
        Absolute path to the config file to back up.

    Returns
    -------
    str
        Path to the backup file.

    Raises
    ------
    SystemExit
        If backup creation fails (exit code 1).
    """
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    backup_path = f"{path}.backup.{timestamp}"
    try:
        shutil.copy2(path, backup_path)
        print(f"Backup created: {backup_path}")
        return backup_path
    except OSError as e:
        print(f"ERROR: Could not create backup: {e}", file=sys.stderr)
        sys.exit(1)


def parse_server_entries(json_string):
    """Parse a JSON string into server entry dict(s).

    Accepts two formats:
      1. Wrapped: {"mcpServers": {"name": {...}}}
      2. Bare:    {"name": {"command": "...", ...}}

    Parameters
    ----------
    json_string : str
        Raw JSON string from the CLI argument.

    Returns
    -------
    dict
        Dictionary mapping server name(s) to their config dicts.

    Raises
    ------
    SystemExit
        If the JSON is invalid or empty (exit code 1).
    """
    try:
        data = json.loads(json_string)
    except json.JSONDecodeError as e:
        print(f"ERROR: Invalid JSON input: {e}", file=sys.stderr)
        sys.exit(1)

    if not isinstance(data, dict) or not data:
        print("ERROR: JSON input must be a non-empty object", file=sys.stderr)
        sys.exit(1)

    # Unwrap mcpServers wrapper if present
    if "mcpServers" in data and isinstance(data["mcpServers"], dict):
        entries = data["mcpServers"]
    else:
        entries = data

    if not entries:
        print("ERROR: No server entries found in JSON input", file=sys.stderr)
        sys.exit(1)

    return entries


def cmd_merge(args):
    """Handle the 'merge' subcommand.

    Merges one or more MCP server entries into the config file.
    Detects conflicts (existing keys) and exits with code 2 unless --force is set.
    Creates a backup before writing. Verifies the write by re-reading.

    Parameters
    ----------
    args : argparse.Namespace
        Parsed CLI arguments with .json_blob and .force attributes.
    """
    entries = parse_server_entries(args.json_blob)
    config = load_config(CONFIG_PATH)

    # Ensure mcpServers section exists
    if "mcpServers" not in config:
        config["mcpServers"] = {}

    existing_servers = config["mcpServers"]

    # Check for conflicts unless --force is set
    if not args.force:
        conflicts = [key for key in entries if key in existing_servers]
        if conflicts:
            print(
                f"CONFLICT: Server(s) already exist: {', '.join(conflicts)}",
                file=sys.stderr,
            )
            print("Use --force to overwrite existing entries.", file=sys.stderr)
            sys.exit(2)

    # Backup before modifying
    create_backup(CONFIG_PATH)

    # Merge entries (server-level replace, not field-level merge)
    for key, value in entries.items():
        existing_servers[key] = value

    # Write updated config
    save_config(CONFIG_PATH, config)

    # Verify by re-reading
    verified_config = load_config(CONFIG_PATH)
    verified_servers = verified_config.get("mcpServers", {})

    all_verified = True
    for key, value in entries.items():
        if key not in verified_servers:
            print(f"VERIFY FAILED: Server '{key}' not found after write", file=sys.stderr)
            all_verified = False
        elif verified_servers[key] != value:
            print(
                f"VERIFY FAILED: Server '{key}' content mismatch after write",
                file=sys.stderr,
            )
            all_verified = False

    if not all_verified:
        print("ERROR: Post-write verification failed", file=sys.stderr)
        sys.exit(1)

    merged_keys = ", ".join(entries.keys())
    print(f"Merged server(s): {merged_keys}")
    print("Verification passed.")


def cmd_remove(args):
    """Handle the 'remove' subcommand.

    Removes one or more MCP server entries from the config file.
    Missing keys produce a warning but are not errors (idempotent).
    Creates a backup before writing. Verifies the removal by re-reading.

    Parameters
    ----------
    args : argparse.Namespace
        Parsed CLI arguments with .server_names list.
    """
    config = load_config(CONFIG_PATH)
    existing_servers = config.get("mcpServers", {})

    # Track which keys will actually be removed
    to_remove = []
    for name in args.server_names:
        if name in existing_servers:
            to_remove.append(name)
        else:
            print(f"WARNING: Server '{name}' not found in config, skipping.")

    if not to_remove:
        print("Nothing to remove.")
        return

    # Backup before modifying
    create_backup(CONFIG_PATH)

    # Remove entries
    for name in to_remove:
        del existing_servers[name]

    # Write updated config
    save_config(CONFIG_PATH, config)

    # Verify by re-reading
    verified_config = load_config(CONFIG_PATH)
    verified_servers = verified_config.get("mcpServers", {})

    all_verified = True
    for name in to_remove:
        if name in verified_servers:
            print(
                f"VERIFY FAILED: Server '{name}' still present after removal",
                file=sys.stderr,
            )
            all_verified = False

    if not all_verified:
        print("ERROR: Post-write verification failed", file=sys.stderr)
        sys.exit(1)

    removed_keys = ", ".join(to_remove)
    print(f"Removed server(s): {removed_keys}")
    print("Verification passed.")


def main():
    """Entry point. Parse arguments and dispatch to the appropriate subcommand."""
    parser = argparse.ArgumentParser(
        description="Manage MCP server entries in the Claude Desktop config."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # -- merge subcommand --
    merge_parser = subparsers.add_parser(
        "merge",
        help="Add or update MCP server entries in the config.",
    )
    merge_parser.add_argument(
        "json_blob",
        help=(
            'JSON string with server config. Accepts {"mcpServers": {...}} '
            'or bare {"server_name": {...}} format.'
        ),
    )
    merge_parser.add_argument(
        "--force",
        action="store_true",
        default=False,
        help="Overwrite existing server entries without conflict error.",
    )

    # -- remove subcommand --
    remove_parser = subparsers.add_parser(
        "remove",
        help="Remove MCP server entries from the config.",
    )
    remove_parser.add_argument(
        "server_names",
        nargs="+",
        help="Name(s) of MCP server(s) to remove.",
    )

    args = parser.parse_args()

    if args.command == "merge":
        cmd_merge(args)
    elif args.command == "remove":
        cmd_remove(args)


if __name__ == "__main__":
    main()
