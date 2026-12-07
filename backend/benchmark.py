import csv
import math
import statistics
import time
from collections import defaultdict
from pathlib import Path

import requests
from web3 import Web3


API = "http://127.0.0.1:8000"
RPC = "http://127.0.0.1:8545"
ITERATIONS = 5
TIMEOUT_SECONDS = 120
OUTPUT = Path(__file__).resolve().parent / "data" / "benchmark_results.csv"

session = requests.Session()
measurements = []


def call_api(action, method, path, expected_status=200, *, payload=None, params=None, record_id=""):
    started = time.perf_counter()
    response = session.request(
        method,
        f"{API}{path}",
        json=payload,
        params=params,
        timeout=TIMEOUT_SECONDS,
    )
    elapsed_ms = (time.perf_counter() - started) * 1000

    try:
        data = response.json()
    except ValueError:
        data = {"detail": response.text}

    row = {
        "action": action,
        "record_id": record_id or data.get("record_id", ""),
        "http_status": response.status_code,
        "elapsed_ms": round(elapsed_ms, 2),
        "transaction_hash": data.get("transaction_hash", ""),
        "gas_used": "",
    }
    measurements.append(row)

    if response.status_code != expected_status:
        raise RuntimeError(
            f"{action} returned HTTP {response.status_code}, "
            f"expected {expected_status}: {data}"
        )

    return data


health = call_api("health_check", "GET", "/api/health")
if not health.get("blockchain_connected"):
    raise RuntimeError("Backend cannot reach Hardhat. Start the Hardhat node first.")

print(f"Connected to local chain {health.get('chain_id')}. Running {ITERATIONS} iterations...")

for number in range(1, ITERATIONS + 1):
    patient_id = f"BENCH{number:03d}"

    created = call_api(
        "create_record",
        "POST",
        "/api/records",
        payload={
            "patient_id": patient_id,
            "resource": {
                "resourceType": "DiagnosticReport",
                "id": f"BENCH-R-{number:03d}",
                "status": "final",
                "code": {"text": "Synthetic benchmark report"},
                "subject": {"reference": f"Patient/{patient_id}"},
                "conclusion": "Synthetic performance test data only.",
            },
        },
    )
    record_id = created["record_id"]

    call_api(
        "grant_permission",
        "POST",
        "/api/consents",
        payload={
            "record_id": record_id,
            "purpose": "Treatment",
            "expires_in_hours": 24,
        },
        record_id=record_id,
    )

    status = call_api(
        "consent_status",
        "GET",
        "/api/consents/status",
        params={"record_id": record_id, "purpose": "Treatment"},
        record_id=record_id,
    )
    if status.get("status") != "active":
        raise RuntimeError(f"Expected active permission, received: {status}")

    call_api(
        "allowed_access",
        "POST",
        "/api/access",
        payload={"record_id": record_id, "purpose": "Treatment"},
        record_id=record_id,
    )

    call_api(
        "revoke_permission",
        "POST",
        "/api/consents/revoke",
        payload={"record_id": record_id, "purpose": "Treatment"},
        record_id=record_id,
    )

    call_api(
        "denied_access",
        "POST",
        "/api/access",
        expected_status=403,
        payload={"record_id": record_id, "purpose": "Treatment"},
        record_id=record_id,
    )

    print(f"Iteration {number}/{ITERATIONS} complete.")

# The denied-access API response does not include its transaction hash.
# Retrieve hashes for all measured actions from the audit endpoint.
audit_response = session.get(f"{API}/api/audit", timeout=TIMEOUT_SECONDS)
audit_response.raise_for_status()
audit_by_record_and_action = {
    (entry["record_id"], entry["action"]): entry.get("transaction_hash", "")
    for entry in audit_response.json()
}

audit_action = {
    "create_record": "record_registered",
    "grant_permission": "consent_granted",
    "allowed_access": "access_allowed",
    "revoke_permission": "consent_revoked",
    "denied_access": "access_denied",
}

web3 = Web3(Web3.HTTPProvider(RPC))
if not web3.is_connected():
    raise RuntimeError("Could not connect to Hardhat to read transaction gas usage.")

for row in measurements:
    if not row["record_id"] or row["action"] not in audit_action:
        continue

    row["transaction_hash"] = row["transaction_hash"] or audit_by_record_and_action.get(
        (row["record_id"], audit_action[row["action"]]), ""
    )

    if row["transaction_hash"]:
        receipt = web3.eth.get_transaction_receipt(row["transaction_hash"])
        row["gas_used"] = receipt["gasUsed"]

OUTPUT.parent.mkdir(parents=True, exist_ok=True)
with OUTPUT.open("w", newline="", encoding="utf-8") as csv_file:
    writer = csv.DictWriter(
        csv_file,
        fieldnames=[
            "action",
            "record_id",
            "http_status",
            "elapsed_ms",
            "transaction_hash",
            "gas_used",
        ],
    )
    writer.writeheader()
    writer.writerows(measurements)

times_by_action = defaultdict(list)
gas_by_action = defaultdict(list)

for row in measurements:
    if row["action"] == "health_check":
        continue
    times_by_action[row["action"]].append(row["elapsed_ms"])
    if row["gas_used"] != "":
        gas_by_action[row["action"]].append(int(row["gas_used"]))

print("\nResults (time includes the local API and, for writes, transaction confirmation):")
for action, times in times_by_action.items():
    ordered = sorted(times)
    p95 = ordered[max(0, math.ceil(0.95 * len(ordered)) - 1)]
    average = statistics.mean(times)
    print(
        f"{action:20} count={len(times):2} "
        f"avg={average:8.2f} ms min={min(times):8.2f} ms "
        f"max={max(times):8.2f} ms p95={p95:8.2f} ms"
    )
    if gas_by_action[action]:
        print(f"{'':20} average gas={statistics.mean(gas_by_action[action]):.0f}")

print(f"\nDetailed results saved to: {OUTPUT}")