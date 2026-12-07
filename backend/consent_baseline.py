import csv
import math
import statistics
import time
from collections import defaultdict
from pathlib import Path

import requests
from web3 import Web3
from main import contract, web3, DOCTOR_ACCOUNT, parse_record_id

API = "http://127.0.0.1:8000"
ITERATIONS = 200
PURPOSE = "Treatment"
OUTPUT = Path(__file__).resolve().parent / "data" / "consent_baseline.csv"

session = requests.Session()


def checked_json(response):
    if not response.ok:
        raise RuntimeError(f"API returned HTTP {response.status_code}: {response.text}")
    return response.json()


health = checked_json(session.get(f"{API}/api/health", timeout=30))
if not health.get("blockchain_connected"):
    raise RuntimeError("Hardhat is not connected. Start the local services first.")

records = checked_json(session.get(f"{API}/api/records", timeout=30))
if not records:
    raise RuntimeError("No current-chain records found. Create a sample record first.")

record_id = records[0]["record_id"]
record_bytes = parse_record_id(record_id)
purpose_hash = Web3.keccak(text=PURPOSE)

status = checked_json(
    session.get(
        f"{API}/api/consents/status",
        params={"record_id": record_id, "purpose": PURPOSE},
        timeout=30,
    )
)

added_test_permission = False
measurements = []

try:
    if not status.get("is_active"):
        grant = checked_json(
            session.post(
                f"{API}/api/consents",
                json={
                    "record_id": record_id,
                    "purpose": PURPOSE,
                    "expires_in_hours": 24,
                },
                timeout=60,
            )
        )
        expires_at = int(grant["expires_at"])
        added_test_permission = True
    else:
        expires_at = int(status["expires_at"])

    doctor = DOCTOR_ACCOUNT.address
    chain_now = int(web3.eth.get_block("latest")["timestamp"])

    # Temporary in-memory centralized baseline; it is not saved to the project DB.
    baseline_db = __import__("sqlite3").connect(":memory:")
    baseline_db.execute(
        """
        CREATE TABLE consent (
            record_id TEXT,
            doctor TEXT,
            purpose TEXT,
            expires_at INTEGER,
            active INTEGER
        )
        """
    )
    baseline_db.execute(
        "INSERT INTO consent VALUES (?, ?, ?, ?, 1)",
        (record_id, doctor.lower(), PURPOSE, expires_at),
    )
    baseline_db.commit()

    def sqlite_baseline_check():
        row = baseline_db.execute(
            """
            SELECT active AND expires_at > ?
            FROM consent
            WHERE record_id = ? AND doctor = ? AND purpose = ?
            """,
            (chain_now, record_id, doctor.lower(), PURPOSE),
        ).fetchone()
        return bool(row and row[0])

    def blockchain_check():
        return bool(
            contract.functions.hasActiveConsent(
                record_bytes,
                doctor,
                purpose_hash,
            ).call()
        )

    # Warm up both paths before timing.
    for _ in range(10):
        sqlite_baseline_check()
        blockchain_check()

    checks = [
        ("SQLite baseline", sqlite_baseline_check),
        ("Blockchain view", blockchain_check),
    ]

    for iteration in range(1, ITERATIONS + 1):
        for name, check in checks:
            started = time.perf_counter()
            allowed = check()
            elapsed_ms = (time.perf_counter() - started) * 1000

            if not allowed:
                raise RuntimeError(f"{name} unexpectedly denied the active permission.")

            measurements.append({
                "method": name,
                "iteration": iteration,
                "elapsed_ms": round(elapsed_ms, 4),
                "allowed": allowed,
            })

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    with OUTPUT.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(
            file,
            fieldnames=["method", "iteration", "elapsed_ms", "allowed"],
        )
        writer.writeheader()
        writer.writerows(measurements)

    grouped = defaultdict(list)
    for item in measurements:
        grouped[item["method"]].append(item["elapsed_ms"])

    print(f"Record used: {record_id}")
    print(f"Iterations per method: {ITERATIONS}")
    for name, values in grouped.items():
        ordered = sorted(values)
        p95 = ordered[math.ceil(0.95 * len(ordered)) - 1]
        print(
            f"{name:18} "
            f"avg={statistics.mean(values):.4f} ms  "
            f"median={statistics.median(values):.4f} ms  "
            f"p95={p95:.4f} ms  "
            f"min={min(values):.4f} ms  "
            f"max={max(values):.4f} ms"
        )
    print(f"CSV saved to: {OUTPUT}")

finally:
    if "baseline_db" in locals():
        baseline_db.close()

    # If this script had to grant permission, revoke that test permission afterward.
    if added_test_permission:
        cleanup = session.post(
            f"{API}/api/consents/revoke",
            json={"record_id": record_id, "purpose": PURPOSE},
            timeout=60,
        )
        if not cleanup.ok:
            print("Warning: the temporary permission could not be revoked; check it in the app.")