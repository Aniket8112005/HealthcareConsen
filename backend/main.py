import jwt
from datetime import timedelta
from fastapi import Depends, FastAPI, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pwdlib import PasswordHash

import base64
import hashlib
import json
import os
import secrets
import sqlite3
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from web3 import Web3


BASE_DIR = Path(__file__).resolve().parent
PROJECT_DIR = BASE_DIR.parent
DATA_DIR = BASE_DIR / "data"
DB_PATH = DATA_DIR / "healthcare.db"
ARTIFACT_PATH = (
    PROJECT_DIR
    / "artifacts"
    / "contracts"
    / "PatientConsent.sol"
    / "PatientConsent.json"
)

load_dotenv(BASE_DIR / ".env")


def required_env(name: str) -> str:
    value = os.getenv(name)
    if not value:
        raise RuntimeError(f"Missing {name} in backend/.env")
    return value

JWT_SECRET_KEY = required_env("JWT_SECRET_KEY")
PASSWORD_HASHER = PasswordHash.recommended()
JWT_ALGORITHM = "HS256"
TOKEN_TTL_MINUTES = 30

DEMO_USERS = {
    os.getenv("DEMO_PATIENT_USERNAME", "patient").strip().lower(): {
        "role": "patient",
        "patient_id": os.getenv("DEMO_PATIENT_ID", "P001"),
        "password_hash": PASSWORD_HASHER.hash(
            required_env("DEMO_PATIENT_PASSWORD")
        ),
    },
    os.getenv("DEMO_DOCTOR_USERNAME", "doctor").strip().lower(): {
        "role": "doctor",
        "password_hash": PASSWORD_HASHER.hash(
            required_env("DEMO_DOCTOR_PASSWORD")
        ),
    },
}

RPC_URL = os.getenv("RPC_URL", "http://127.0.0.1:8545")
EXPECTED_CHAIN_ID = int(os.getenv("EXPECTED_CHAIN_ID", "31337"))
CONTRACT_ADDRESS = Web3.to_checksum_address(required_env("CONTRACT_ADDRESS"))
PATIENT_ACCOUNT = Web3().eth.account.from_key(required_env("PATIENT_PRIVATE_KEY"))
DOCTOR_ACCOUNT = Web3().eth.account.from_key(required_env("DOCTOR_PRIVATE_KEY"))

encryption_key = base64.urlsafe_b64decode(required_env("RECORD_ENCRYPTION_KEY"))
if len(encryption_key) != 32:
    raise RuntimeError("RECORD_ENCRYPTION_KEY must decode to 32 bytes")
cipher = AESGCM(encryption_key)

if not ARTIFACT_PATH.exists():
    raise RuntimeError(f"Contract artifact not found: {ARTIFACT_PATH}")

artifact = json.loads(ARTIFACT_PATH.read_text(encoding="utf-8"))
web3 = Web3(Web3.HTTPProvider(RPC_URL))
contract = web3.eth.contract(
    address=CONTRACT_ADDRESS,
    abi=artifact["abi"],
)

app = FastAPI(title="Healthcare Consent API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

security = HTTPBearer(auto_error=False)


class LoginInput(BaseModel):
    username: str = Field(min_length=1, max_length=80)
    password: str = Field(min_length=1, max_length=200)


@app.post("/api/auth/login")
def login(request: LoginInput):
    username = request.username.strip().lower()
    user = DEMO_USERS.get(username)

    if user is None or not PASSWORD_HASHER.verify(
        request.password,
        user["password_hash"],
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid username or password",
        )

    token = jwt.encode(
        {
            "sub": username,
            "role": user["role"],
            "exp": datetime.now(timezone.utc)
            + timedelta(minutes=TOKEN_TTL_MINUTES),
        },
        JWT_SECRET_KEY,
        algorithm=JWT_ALGORITHM,
    )

    return {
        "access_token": token,
        "token_type": "bearer",
        "username": username,
        "role": user["role"],
        "expires_in_minutes": TOKEN_TTL_MINUTES,
    }

def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(security),
) -> dict[str, str]:
    if credentials is None:
        raise HTTPException(
            status_code=401,
            detail="Please log in first.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        payload = jwt.decode(
            credentials.credentials,
            JWT_SECRET_KEY,
            algorithms=[JWT_ALGORITHM],
        )
    except jwt.PyJWTError:
        raise HTTPException(
            status_code=401,
            detail="Your login has expired or is invalid. Please log in again.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    username = payload.get("sub")
    role = payload.get("role")
    user = DEMO_USERS.get(username) if isinstance(username, str) else None

    if user is None or user["role"] != role:
        raise HTTPException(status_code=401, detail="Invalid login.")

    return {"username": username, "role": role}


def require_role(role: str):
    def check_role(user: dict[str, str] = Depends(get_current_user)):
        if user["role"] != role:
            raise HTTPException(
                status_code=403,
                detail=f"This action requires the {role} demo role.",
            )
        return user

    return check_role

def db_write(sql: str, values: tuple = ()) -> None:
    DATA_DIR.mkdir(exist_ok=True)
    connection = sqlite3.connect(DB_PATH)
    try:
        connection.execute(sql, values)
        connection.commit()
    finally:
        connection.close()


def db_one(sql: str, values: tuple = ()):
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    try:
        return connection.execute(sql, values).fetchone()
    finally:
        connection.close()


def initialize_database() -> None:
    DATA_DIR.mkdir(exist_ok=True)
    connection = sqlite3.connect(DB_PATH)
    try:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS records (
                record_id TEXT PRIMARY KEY,
                patient_id TEXT NOT NULL,
                owner_username TEXT NOT NULL DEFAULT 'patient',
                resource_type TEXT NOT NULL,
                nonce BLOB NOT NULL,
                ciphertext BLOB NOT NULL,
                salt BLOB NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )

        columns = {
            row[1]
            for row in connection.execute("PRAGMA table_info(records)").fetchall()
        }
        if "owner_username" not in columns:
            connection.execute(
                "ALTER TABLE records "
                "ADD COLUMN owner_username TEXT NOT NULL DEFAULT 'patient'"
            )

        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                record_id TEXT NOT NULL,
                action TEXT NOT NULL,
                allowed INTEGER NOT NULL,
                reason TEXT NOT NULL,
                transaction_hash TEXT,
                created_at TEXT NOT NULL
            )
            """
        )
        
        connection.commit()
    finally:
        connection.close()


initialize_database()


def require_chain() -> None:
    if not web3.is_connected():
        raise HTTPException(
            status_code=503,
            detail="Cannot reach Hardhat. Keep the Hardhat node window running.",
        )

    actual_chain_id = int(web3.eth.chain_id)
    if actual_chain_id != EXPECTED_CHAIN_ID:
        raise HTTPException(
            status_code=503,
            detail=(
                f"Wrong network: expected chain ID {EXPECTED_CHAIN_ID}, "
                f"connected to {actual_chain_id}."
            ),
        )

    if not web3.eth.get_code(CONTRACT_ADDRESS):
        raise HTTPException(
            status_code=503,
            detail=(
                "No contract is deployed at CONTRACT_ADDRESS on this network. "
                "Deploy PatientConsent and update backend/.env."
            ),
        )


def parse_record_id(record_id: str) -> bytes:
    value = record_id.strip()
    if value.startswith("0x"):
        value = value[2:]

    try:
        result = bytes.fromhex(value)
    except ValueError:
        raise HTTPException(status_code=400, detail="Record ID must be hexadecimal")

    if len(result) != 32:
        raise HTTPException(status_code=400, detail="Record ID must be 32 bytes")

    return result


def require_patient_owns_record(record_id: str, username: str) -> str:
    normalized_id = Web3.to_hex(parse_record_id(record_id))
    row = db_one(
        "SELECT owner_username FROM records WHERE record_id = ?",
        (normalized_id,),
    )
    if row is None or row["owner_username"] != username:
        # Return the same response for missing and non-owned IDs.
        raise HTTPException(status_code=404, detail="Record not found")
    return normalized_id


def send_transaction(function, account) -> str:
    require_chain()

    gas_estimate = function.estimate_gas({"from": account.address})
    transaction = function.build_transaction(
        {
            "from": account.address,
            "nonce": web3.eth.get_transaction_count(account.address, "pending"),
            "chainId": web3.eth.chain_id,
            "gas": gas_estimate + 50_000,
            "gasPrice": web3.eth.gas_price,
        }
    )

    signed = account.sign_transaction(transaction)
    tx_hash = web3.eth.send_raw_transaction(signed.raw_transaction)
    receipt = web3.eth.wait_for_transaction_receipt(tx_hash)

    if receipt["status"] != 1:
        raise HTTPException(status_code=502, detail="Blockchain transaction failed")

    return Web3.to_hex(tx_hash)


def add_audit(
    record_id: str,
    action: str,
    allowed: bool,
    reason: str,
    transaction_hash: str | None = None,
) -> None:
    db_write(
        """
        INSERT INTO audit
            (record_id, action, allowed, reason, transaction_hash, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            record_id,
            action,
            int(allowed),
            reason,
            transaction_hash,
            datetime.now(timezone.utc).isoformat(),
        ),
    )


class RecordInput(BaseModel):
    patient_id: str = Field(min_length=1, max_length=40)
    resource: dict[str, Any]


class AccessInput(BaseModel):
    record_id: str
    purpose: str = Field(min_length=1, max_length=80)


class GrantInput(AccessInput):
    expires_in_hours: int = Field(default=24, ge=1, le=720)


@app.get("/")
def home():
    return {"message": "Healthcare Consent API is running"}


@app.get("/api/health")
def health():
    connected = web3.is_connected()
    return {
        "api": "running",
        "blockchain_connected": connected,
        "chain_id": web3.eth.chain_id if connected else None,
        "contract_address": CONTRACT_ADDRESS,
    }


@app.post("/api/records")
def create_record(request: RecordInput, user: dict = Depends(require_role("patient"))):
    require_chain()

    allowed_resources = {
        "Patient",
        "Condition",
        "Observation",
        "DiagnosticReport",
        "Encounter",
    }
    resource_type = request.resource.get("resourceType")

    if resource_type not in allowed_resources:
        raise HTTPException(
            status_code=400,
            detail=f"resourceType must be one of: {', '.join(sorted(allowed_resources))}",
        )

    patient_id = user["patient_id"]
    resource = dict(request.resource)
    resource["subject"] = {"reference": f"Patient/{patient_id}"}

    record_bytes = secrets.token_bytes(32)
    record_id = Web3.to_hex(record_bytes)
    plaintext = json.dumps(
        resource,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")

    nonce = secrets.token_bytes(12)
    salt = secrets.token_bytes(16)
    ciphertext = cipher.encrypt(nonce, plaintext, record_bytes)
    fingerprint = hashlib.sha256(salt + plaintext).digest()

    tx_hash = send_transaction(
        contract.functions.registerRecord(record_bytes, fingerprint),
        PATIENT_ACCOUNT,
    )

    db_write(
        """
        INSERT INTO records
            (record_id, patient_id, owner_username, resource_type, nonce, ciphertext, salt, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            record_id,
            patient_id,
            user["username"],
            resource_type,
            nonce,
            ciphertext,
            salt,
            datetime.now(timezone.utc).isoformat(),
        ),
    )

    add_audit(record_id, "record_registered", True, "registered", tx_hash)

    return {
        "record_id": record_id,
        "resource_type": resource_type,
        "transaction_hash": tx_hash,
        "storage": "encrypted local SQLite",
    }


@app.get("/api/records")
def list_records(user: dict = Depends(require_role("patient"))):
    """List local records that are still registered on the current chain."""
    require_chain()

    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    try:
        rows = connection.execute(
            "SELECT record_id, patient_id, resource_type, created_at "
            "FROM records WHERE owner_username = ? ORDER BY created_at DESC",
            (user["username"],),
        ).fetchall()
    finally:
        connection.close()

    current_records = []
    for row in rows:
        try:
            contract.functions.getFingerprint(
                parse_record_id(row["record_id"])
            ).call()
        except Exception:
            # A local Hardhat restart clears its chain state. Do not present
            # records that remain in SQLite but no longer exist on-chain.
            continue

        current_records.append(
            {
                "record_id": row["record_id"],
                "patient_id": row["patient_id"],
                "resource_type": row["resource_type"],
                "created_at": row["created_at"],
            }
        )

    return current_records


@app.post("/api/consents")
def grant_consent(request: GrantInput, user: dict = Depends(require_role("patient"))):
    require_chain()
    record_id = require_patient_owns_record(request.record_id, user["username"])
    record_bytes = parse_record_id(record_id)
    purpose = request.purpose.strip()

    latest_block = web3.eth.get_block("latest")
    expires_at = int(latest_block["timestamp"]) + request.expires_in_hours * 3600
    purpose_hash = Web3.keccak(text=purpose)

    tx_hash = send_transaction(
        contract.functions.grantConsent(
            record_bytes,
            DOCTOR_ACCOUNT.address,
            purpose_hash,
            expires_at,
        ),
        PATIENT_ACCOUNT,
    )

    add_audit(record_id, "consent_granted", True, purpose, tx_hash)

    return {
        "status": "granted",
        "doctor": DOCTOR_ACCOUNT.address,
        "expires_at": expires_at,
        "transaction_hash": tx_hash,
    }


@app.post("/api/consents/revoke")
def revoke_consent(request: AccessInput, user: dict = Depends(require_role("patient"))):
    require_chain()
    record_id = require_patient_owns_record(request.record_id, user["username"])
    record_bytes = parse_record_id(record_id)
    purpose_hash = Web3.keccak(text=request.purpose.strip())

    tx_hash = send_transaction(
        contract.functions.revokeConsent(
            record_bytes,
            DOCTOR_ACCOUNT.address,
            purpose_hash,
        ),
        PATIENT_ACCOUNT,
    )

    add_audit(record_id, "consent_revoked", True, request.purpose, tx_hash)

    return {"status": "revoked", "transaction_hash": tx_hash}


@app.get("/api/consents/status")
def get_consent_status(record_id: str, purpose: str, user: dict = Depends(get_current_user)):
    """Report the latest consent decision from contract events."""
    require_chain()
    record_bytes = parse_record_id(record_id)
    record_id = Web3.to_hex(record_bytes)
    purpose_text = purpose.strip()
    if not purpose_text:
        raise HTTPException(status_code=400, detail="Purpose is required")

    row = db_one(
        "SELECT owner_username FROM records WHERE record_id = ?",
        (record_id,),
    )
    if row is None or (
        user["role"] == "patient" and row["owner_username"] != user["username"]
    ):
        raise HTTPException(status_code=404, detail="Record not found")

    purpose_hash = Web3.keccak(text=purpose_text)
    relevant_events = []

    for event_name in ("ConsentGranted", "ConsentRevoked"):
        event_type = getattr(contract.events, event_name)
        for log in event_type().get_logs(from_block=0, to_block="latest"):
            args = log["args"]
            if (
                bytes(args["recordId"]) == record_bytes
                and args["doctor"].lower() == DOCTOR_ACCOUNT.address.lower()
                and bytes(args["purpose"]) == bytes(purpose_hash)
            ):
                relevant_events.append((log, event_name))

    if not relevant_events:
        return {
            "record_id": record_id,
            "purpose": purpose_text,
            "doctor": DOCTOR_ACCOUNT.address,
            "status": "not_granted",
            "is_active": False,
            "expires_at": None,
            "expires_at_utc": None,
        }

    latest_log, latest_event = max(
        relevant_events,
        key=lambda item: (item[0]["blockNumber"], item[0]["logIndex"]),
    )

    if latest_event == "ConsentRevoked":
        status = "revoked"
        expires_at = None
    else:
        expires_at = int(latest_log["args"]["expiresAt"])
        chain_now = int(web3.eth.get_block("latest")["timestamp"])
        status = "active" if expires_at > chain_now else "expired"

    return {
        "record_id": record_id,
        "purpose": purpose_text,
        "doctor": DOCTOR_ACCOUNT.address,
        "status": status,
        "is_active": status == "active",
        "expires_at": expires_at,
        "expires_at_utc": (
            datetime.fromtimestamp(expires_at, tz=timezone.utc).isoformat()
            if expires_at is not None
            else None
        ),
        "source": "blockchain events",
    }


@app.post("/api/access")
def request_access(request: AccessInput, user: dict = Depends(require_role("doctor"))):
    require_chain()
    record_bytes = parse_record_id(request.record_id)
    purpose = request.purpose.strip()
    purpose_hash = Web3.keccak(text=purpose)

    row = db_one(
        "SELECT * FROM records WHERE record_id = ?",
        (request.record_id,),
    )
    if row is None:
        raise HTTPException(status_code=404, detail="Record not found")

    allowed = contract.functions.hasActiveConsent(
        record_bytes,
        DOCTOR_ACCOUNT.address,
        purpose_hash,
    ).call()

    if not allowed:
        tx_hash = send_transaction(
            contract.functions.requestAccess(record_bytes, purpose_hash),
            DOCTOR_ACCOUNT,
        )
        add_audit(request.record_id, "access_denied", False, "no active consent", tx_hash)
        raise HTTPException(status_code=403, detail="No active consent; denial logged")

    try:
        plaintext = cipher.decrypt(
            bytes(row["nonce"]),
            bytes(row["ciphertext"]),
            record_bytes,
        )
    except Exception:
        add_audit(request.record_id, "access_denied", False, "decryption failed")
        raise HTTPException(status_code=409, detail="Record could not be decrypted")

    stored_fingerprint = contract.functions.getFingerprint(record_bytes).call()
    actual_fingerprint = hashlib.sha256(bytes(row["salt"]) + plaintext).digest()

    if actual_fingerprint != stored_fingerprint:
        add_audit(request.record_id, "access_denied", False, "fingerprint mismatch")
        raise HTTPException(status_code=409, detail="Integrity check failed; record blocked")

    tx_hash = send_transaction(
        contract.functions.requestAccess(record_bytes, purpose_hash),
        DOCTOR_ACCOUNT,
    )
    add_audit(request.record_id, "access_allowed", True, purpose, tx_hash)

    return {
        "allowed": True,
        "record": json.loads(plaintext.decode("utf-8")),
        "transaction_hash": tx_hash,
    }


@app.get("/api/audit")
def get_audit(user: dict = Depends(get_current_user)):
    require_chain()

    if user["role"] == "patient":
        connection = sqlite3.connect(DB_PATH)
        connection.row_factory = sqlite3.Row
        try:
            visible_record_ids = {
                row["record_id"].lower()
                for row in connection.execute(
                    "SELECT record_id FROM records WHERE owner_username = ?",
                    (user["username"],),
                ).fetchall()
            }
        finally:
            connection.close()
    else:
        # The demo doctor can see audit entries only for records with a
        # consent or access event addressed to that doctor's account.
        visible_record_ids = set()
        for event_name in ("ConsentGranted", "AccessAttempted"):
            event_type = getattr(contract.events, event_name)
            for log in event_type().get_logs(from_block=0, to_block="latest"):
                args = log["args"]
                if args["doctor"].lower() == DOCTOR_ACCOUNT.address.lower():
                    visible_record_ids.add(
                        Web3.to_hex(args["recordId"]).lower()
                    )

    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    try:
        local_rows = [
            dict(row)
            for row in connection.execute(
                "SELECT * FROM audit ORDER BY id DESC"
            ).fetchall()
        ]
    finally:
        connection.close()

    local_rows = [
        row for row in local_rows
        if row["record_id"].lower() in visible_record_ids
    ]

    local_by_hash = {
        row["transaction_hash"]: row
        for row in local_rows
        if row["transaction_hash"]
    }

    event_specs = [
        ("RecordRegistered", "record_registered"),
        ("ConsentGranted", "consent_granted"),
        ("ConsentRevoked", "consent_revoked"),
        ("AccessAttempted", None),
    ]

    results = []

    for event_name, default_action in event_specs:
        event_type = getattr(contract.events, event_name)

        for log in event_type().get_logs(from_block=0, to_block="latest"):
            args = log["args"]
            record_id = Web3.to_hex(args["recordId"])
            if record_id.lower() not in visible_record_ids:
                continue

            tx_hash = Web3.to_hex(log["transactionHash"])
            local_entry = local_by_hash.pop(tx_hash, None)

            if event_name == "AccessAttempted":
                allowed = bool(args["allowed"])
                action = "access_allowed" if allowed else "access_denied"
            else:
                allowed = True
                action = default_action

            block = web3.eth.get_block(log["blockNumber"])
            created_at = datetime.fromtimestamp(
                int(block["timestamp"]),
                tz=timezone.utc,
            ).isoformat()

            results.append(
                {
                    "id": f"{tx_hash}-{log['logIndex']}",
                    "record_id": record_id,
                    "action": action,
                    "allowed": allowed,
                    "reason": (
                        local_entry["reason"]
                        if local_entry
                        else "On-chain contract event"
                    ),
                    "transaction_hash": tx_hash,
                    "created_at": created_at,
                    "source": "blockchain",
                }
            )

    # Keep local entries with no matching contract event, such as a
    # fingerprint-mismatch denial, visible in the activity list.
    for row in local_rows:
        if (
            not row["transaction_hash"]
            or row["transaction_hash"] in local_by_hash
        ):
            results.append(
                {
                    **row,
                    "allowed": bool(row["allowed"]),
                    "source": "local",
                }
            )

    results.sort(key=lambda item: item["created_at"], reverse=True)
    return results
