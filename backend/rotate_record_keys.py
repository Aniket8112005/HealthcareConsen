"""Dry-run or apply a versioned envelope-encryption key rotation."""

import argparse
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import main


def _needs_rotation(row: Any) -> bool:
    return row["wrapped_key"] is None or row["key_version"] != main.CURRENT_KEY_ID


def _backup_database(database: Path) -> Path:
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S-%f")
    backup = database.with_name(
        f"{database.stem}.backup-before-key-rotation-{timestamp}{database.suffix}"
    )
    source = sqlite3.connect(database)
    destination = sqlite3.connect(backup)
    try:
        source.backup(destination)
        destination.commit()
    finally:
        destination.close()
        source.close()
    return backup


def rotate_database(database: Path, *, apply: bool = False) -> dict[str, Any]:
    """Check records or rotate them atomically, making a DB backup before writes."""
    database = Path(database)
    if not database.is_file():
        raise FileNotFoundError(f"Database file does not exist: {database}")

    connection = sqlite3.connect(database)
    connection.row_factory = sqlite3.Row
    backup_path = None
    try:
        rows = connection.execute(
            "SELECT record_id, nonce, ciphertext, key_nonce, wrapped_key, key_version "
            "FROM records ORDER BY record_id"
        ).fetchall()
        pending = [row for row in rows if _needs_rotation(row)]

        # Preflight every row before writing or creating a backup. This catches
        # missing old keys and corrupted envelopes without partially rotating data.
        for row in pending:
            main.decrypt_record(bytes.fromhex(row["record_id"][2:]), row)

        if not apply or not pending:
            connection.rollback()
            return {
                "records_checked": len(rows),
                "records_to_rotate": len(pending),
                "records_rotated": 0,
                "backup_path": None,
                "dry_run": not apply,
            }

        backup_path = _backup_database(database)
        connection.execute("BEGIN IMMEDIATE")
        # Read again after beginning the write transaction so these are the
        # exact rows being updated.
        rows = connection.execute(
            "SELECT record_id, nonce, ciphertext, key_nonce, wrapped_key, key_version "
            "FROM records ORDER BY record_id"
        ).fetchall()
        rotated = 0
        for row in rows:
            if not _needs_rotation(row):
                continue
            record_id = bytes.fromhex(row["record_id"][2:])
            plaintext = main.decrypt_record(record_id, row)
            nonce, ciphertext, key_nonce, wrapped_key, key_version = (
                main.encrypt_record(record_id, plaintext)
            )
            connection.execute(
                "UPDATE records SET nonce = ?, ciphertext = ?, key_nonce = ?, "
                "wrapped_key = ?, key_version = ? WHERE record_id = ?",
                (
                    nonce,
                    ciphertext,
                    key_nonce,
                    wrapped_key,
                    key_version,
                    row["record_id"],
                ),
            )
            rotated += 1
        connection.commit()
        return {
            "records_checked": len(rows),
            "records_to_rotate": len(pending),
            "records_rotated": rotated,
            "backup_path": str(backup_path),
            "dry_run": False,
        }
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def main_cli() -> None:
    parser = argparse.ArgumentParser(
        description="Rotate CareLedger record encryption keys (dry-run by default)."
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Create a SQLite backup, then re-encrypt records with the current key.",
    )
    parser.add_argument(
        "--database",
        type=Path,
        default=main.DB_PATH,
        help="SQLite database path (defaults to backend/data/healthcare.db).",
    )
    args = parser.parse_args()

    result = rotate_database(args.database, apply=args.apply)
    mode = "Applied rotation" if args.apply else "Dry run"
    print(
        f"{mode}: checked {result['records_checked']} records; "
        f"{result['records_to_rotate']} require rotation."
    )
    if result["backup_path"]:
        print(f"Database backup created: {result['backup_path']}")
    if args.apply:
        print(f"Records rotated: {result['records_rotated']}")


if __name__ == "__main__":
    main_cli()
