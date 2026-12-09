"""Verify or restore a SQLite backup after checking every record can decrypt."""

import argparse
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import main


def _record_id_bytes(value: str) -> bytes:
    normalized = value[2:] if value.startswith("0x") else value
    return bytes.fromhex(normalized)


def _copy_database(source_path: Path, destination_path: Path) -> None:
    source = sqlite3.connect(source_path)
    destination = sqlite3.connect(destination_path)
    try:
        source.backup(destination)
        destination.commit()
    finally:
        destination.close()
        source.close()


def _verify_database(database: Path) -> int:
    connection = sqlite3.connect(f"{database.resolve().as_uri()}?mode=ro", uri=True)
    connection.row_factory = sqlite3.Row
    try:
        rows = connection.execute(
            "SELECT record_id, nonce, ciphertext, key_nonce, wrapped_key, key_version "
            "FROM records ORDER BY record_id"
        ).fetchall()
        for row in rows:
            main.decrypt_record(_record_id_bytes(row["record_id"]), row)
        return len(rows)
    finally:
        connection.close()


def _rollback_snapshot(database: Path) -> Path:
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S-%f")
    snapshot = database.with_name(
        f"{database.stem}.backup-before-restore-{timestamp}{database.suffix}"
    )
    _copy_database(database, snapshot)
    return snapshot


def restore_backup(
    backup_path: Path, database_path: Path | None = None, *, apply: bool = False
) -> dict[str, Any]:
    """Verify a backup; with apply=True, snapshot then atomically replace the DB."""
    backup_path = Path(backup_path).resolve()
    database = Path(database_path or main.DB_PATH).resolve()
    if not backup_path.is_file():
        raise FileNotFoundError(f"Backup file does not exist: {backup_path}")
    if backup_path == database:
        raise ValueError("The backup and live database paths must be different")

    records_checked = _verify_database(backup_path)
    if not apply:
        return {
            "records_checked": records_checked,
            "restored": False,
            "rollback_snapshot_path": None,
        }
    if records_checked == 0:
        raise ValueError("Refusing to restore a backup that contains no records")

    database.parent.mkdir(parents=True, exist_ok=True)
    rollback_path = _rollback_snapshot(database) if database.is_file() else None
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S-%f")
    staged_path = database.with_name(
        f"{database.stem}.restore-staging-{timestamp}{database.suffix}"
    )
    try:
        _copy_database(backup_path, staged_path)
        staged_records = _verify_database(staged_path)
        if staged_records != records_checked:
            raise RuntimeError("Staged restore record count differs from verified backup")
        os.replace(staged_path, database)
    finally:
        if staged_path.exists():
            staged_path.unlink()

    return {
        "records_checked": records_checked,
        "restored": True,
        "rollback_snapshot_path": str(rollback_path) if rollback_path else None,
    }


def main_cli() -> None:
    parser = argparse.ArgumentParser(
        description="Verify or restore a CareLedger SQLite backup."
    )
    parser.add_argument(
        "backup",
        type=Path,
        help="Path to the SQLite backup file to inspect or restore.",
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Snapshot the current DB, then replace it with the verified backup.",
    )
    parser.add_argument(
        "--database",
        type=Path,
        default=main.DB_PATH,
        help="Live SQLite database path (defaults to backend/data/healthcare.db).",
    )
    args = parser.parse_args()

    result = restore_backup(args.backup, args.database, apply=args.apply)
    mode = "Restored" if args.apply else "Dry run"
    print(f"{mode}: verified {result['records_checked']} encrypted records.")
    if result["rollback_snapshot_path"]:
        print(f"Current database snapshot created: {result['rollback_snapshot_path']}")


if __name__ == "__main__":
    main_cli()
