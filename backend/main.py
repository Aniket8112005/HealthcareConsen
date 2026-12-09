import jwt
from datetime import timedelta
from fastapi import Depends, FastAPI, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pwdlib import PasswordHash
from eth_account import Account
from eth_account.messages import encode_defunct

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
DATA_DIR = Path(os.getenv("CARELEDGER_DATA_DIR", BASE_DIR / "data"))
DB_PATH = Path(os.getenv("CARELEDGER_DB_PATH", DATA_DIR / "healthcare.db"))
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

RPC_URL = os.getenv("RPC_URL", "http://127.0.0.1:8545")
EXPECTED_CHAIN_ID = int(os.getenv("EXPECTED_CHAIN_ID", "31337"))
CONTRACT_ADDRESS = Web3.to_checksum_address(required_env("CONTRACT_ADDRESS"))
PATIENT_ADDRESS = Web3.to_checksum_address(required_env("PATIENT_WALLET_ADDRESS"))
DOCTOR_ADDRESS = Web3.to_checksum_address(required_env("DOCTOR_WALLET_ADDRESS"))


def additional_wallet_addresses(name: str) -> list[str]:
    addresses = []
    for value in os.getenv(name, "").split(","):
        value = value.strip()
        if value:
            try:
                addresses.append(Web3.to_checksum_address(value))
            except ValueError as error:
                raise RuntimeError(f"{name} contains an invalid wallet address") from error
    return addresses


PATIENT_USERNAME = os.getenv("DEMO_PATIENT_USERNAME", "patient").strip().lower()
DOCTOR_USERNAME = os.getenv("DEMO_DOCTOR_USERNAME", "doctor").strip().lower()
PATIENT_ID = os.getenv("DEMO_PATIENT_ID", "P001")

WALLET_USERS_BY_ADDRESS: dict[str, dict[str, str]] = {}


def register_wallet(address: str, username: str, role: str, patient_id: str | None = None):
    key = address.lower()
    if key in WALLET_USERS_BY_ADDRESS or any(
        user["username"] == username for user in WALLET_USERS_BY_ADDRESS.values()
    ):
        raise RuntimeError("A wallet address or username is configured more than once")
    user = {"username": username, "role": role, "wallet_address": address}
    if patient_id is not None:
        user["patient_id"] = patient_id
    WALLET_USERS_BY_ADDRESS[key] = user


register_wallet(PATIENT_ADDRESS, PATIENT_USERNAME, "patient", PATIENT_ID)
register_wallet(DOCTOR_ADDRESS, DOCTOR_USERNAME, "doctor")

for index, address in enumerate(additional_wallet_addresses("ADDITIONAL_PATIENT_WALLET_ADDRESSES"), start=2):
    register_wallet(address, f"patient{index}", "patient", f"P{index:03d}")

for index, address in enumerate(additional_wallet_addresses("ADDITIONAL_DOCTOR_WALLET_ADDRESSES"), start=2):
    register_wallet(address, f"doctor{index}", "doctor")

WALLET_USERS_BY_USERNAME = {
    user["username"]: user for user in WALLET_USERS_BY_ADDRESS.values()
}

DEMO_USERS = {
    PATIENT_USERNAME: {
        **WALLET_USERS_BY_USERNAME[PATIENT_USERNAME],
        "password_hash": PASSWORD_HASHER.hash(
            required_env("DEMO_PATIENT_PASSWORD")
        ),
    },
    DOCTOR_USERNAME: {
        **WALLET_USERS_BY_USERNAME[DOCTOR_USERNAME],
        "password_hash": PASSWORD_HASHER.hash(
            required_env("DEMO_DOCTOR_PASSWORD")
        ),
    },
}

def decode_encryption_key(value: str, setting_name: str) -> bytes:
    try:
        key = base64.urlsafe_b64decode(value)
    except (ValueError, TypeError) as error:
        raise RuntimeError(f"{setting_name} must be a URL-safe base64 key") from error
    if len(key) != 32:
        raise RuntimeError(f"{setting_name} must decode to 32 bytes")
    return key


CURRENT_KEY_ID = os.getenv("RECORD_ENCRYPTION_KEY_ID", "v1").strip()
if not CURRENT_KEY_ID:
    raise RuntimeError("RECORD_ENCRYPTION_KEY_ID cannot be empty")

master_keys: dict[str, bytes] = {
    CURRENT_KEY_ID: decode_encryption_key(
        required_env("RECORD_ENCRYPTION_KEY"), "RECORD_ENCRYPTION_KEY"
    )
}
previous_keys_json = os.getenv("RECORD_ENCRYPTION_PREVIOUS_KEYS", "{}").strip()
try:
    previous_keys = json.loads(previous_keys_json)
except json.JSONDecodeError as error:
    raise RuntimeError("RECORD_ENCRYPTION_PREVIOUS_KEYS must be a JSON object") from error
if not isinstance(previous_keys, dict):
    raise RuntimeError("RECORD_ENCRYPTION_PREVIOUS_KEYS must be a JSON object")
for key_id, value in previous_keys.items():
    if not isinstance(key_id, str) or not key_id.strip() or not isinstance(value, str):
        raise RuntimeError("Previous encryption keys must map non-empty IDs to base64 keys")
    if key_id in master_keys:
        raise RuntimeError(f"Encryption key ID {key_id!r} is configured more than once")
    master_keys[key_id] = decode_encryption_key(
        value, f"RECORD_ENCRYPTION_PREVIOUS_KEYS[{key_id!r}]"
    )

master_ciphers = {key_id: AESGCM(key) for key_id, key in master_keys.items()}
LEGACY_KEY_ID = os.getenv("RECORD_ENCRYPTION_LEGACY_KEY_ID", CURRENT_KEY_ID).strip()
if LEGACY_KEY_ID not in master_ciphers:
    raise RuntimeError(
        "RECORD_ENCRYPTION_LEGACY_KEY_ID must name the current or a previous key"
    )
# Keep this alias for legacy test fixtures and any existing internal references.
cipher = master_ciphers[CURRENT_KEY_ID]


def encrypt_record(
    record_id: bytes, plaintext: bytes
) -> tuple[bytes, bytes, bytes, bytes, str]:
    """Encrypt a record with a random data key and wrap that key with the master key."""
    data_key = secrets.token_bytes(32)
    data_nonce = secrets.token_bytes(12)
    key_nonce = secrets.token_bytes(12)
    encrypted = AESGCM(data_key).encrypt(data_nonce, plaintext, record_id)
    wrapped_key = master_ciphers[CURRENT_KEY_ID].encrypt(
        key_nonce, data_key, record_id
    )
    return data_nonce, encrypted, key_nonce, wrapped_key, CURRENT_KEY_ID


def decrypt_record(record_id: bytes, row: Any) -> bytes:
    """Decrypt envelope-encrypted rows and retain compatibility with legacy rows."""
    wrapped_key = row["wrapped_key"]
    key_nonce = row["key_nonce"]
    if wrapped_key is None and key_nonce is None:
        # Legacy reports were encrypted directly with the configured legacy key.
        record_cipher = master_ciphers[LEGACY_KEY_ID]
    elif wrapped_key is None or key_nonce is None:
        raise ValueError("Record key envelope is incomplete")
    else:
        try:
            key_version = row["key_version"]
        except (KeyError, IndexError):
            key_version = None
        key_id = key_version or LEGACY_KEY_ID
        wrapping_cipher = master_ciphers.get(key_id)
        if wrapping_cipher is None:
            raise ValueError(f"Master key {key_id!r} is not configured")
        data_key = wrapping_cipher.decrypt(
            bytes(key_nonce), bytes(wrapped_key), record_id
        )
        if len(data_key) != 32:
            raise ValueError("Record data key has an invalid length")
        record_cipher = AESGCM(data_key)

    return record_cipher.decrypt(
        bytes(row["nonce"]), bytes(row["ciphertext"]), record_id
    )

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


class WalletChallengeInput(BaseModel):
    address: str = Field(min_length=42, max_length=42)


class WalletVerifyInput(BaseModel):
    address: str = Field(min_length=42, max_length=42)
    message: str = Field(min_length=1, max_length=1000)
    signature: str = Field(min_length=1, max_length=200)


def create_login_token(username: str) -> dict[str, Any]:
    user = WALLET_USERS_BY_USERNAME[username]
    role = user["role"]
    token = jwt.encode(
        {
            "sub": username,
            "role": role,
            "wallet_address": user["wallet_address"],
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
        "role": role,
        "wallet_address": user["wallet_address"],
        "patient_id": user.get("patient_id"),
        "expires_in_minutes": TOKEN_TTL_MINUTES,
    }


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

    return create_login_token(username)


@app.post("/api/auth/challenge")
def create_wallet_challenge(request: WalletChallengeInput):
    try:
        address = Web3.to_checksum_address(request.address)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid wallet address.")

    user = WALLET_USERS_BY_ADDRESS.get(address.lower())
    if user is None:
        raise HTTPException(
            status_code=403,
            detail="This wallet is not enrolled as a demo patient or doctor.",
        )

    now = int(datetime.now(timezone.utc).timestamp())
    expires_at = now + 300
    nonce = secrets.token_urlsafe(24)
    message = (
        "CareLedger wallet sign-in\n"
        f"Wallet: {address}\n"
        f"Role: {user['role']}\n"
        f"Chain ID: {EXPECTED_CHAIN_ID}\n"
        f"Nonce: {nonce}\n"
        f"Issued at: {datetime.fromtimestamp(now, timezone.utc).isoformat()}\n"
        f"Expires at: {datetime.fromtimestamp(expires_at, timezone.utc).isoformat()}\n\n"
        "Sign this message to prove you control this wallet. This does not send a transaction."
    )

    DATA_DIR.mkdir(exist_ok=True)
    with sqlite3.connect(DB_PATH) as connection:
        connection.execute(
            "INSERT INTO auth_challenges (nonce, address, message, expires_at, used) "
            "VALUES (?, ?, ?, ?, 0)",
            (nonce, address, message, expires_at),
        )
        connection.commit()

    return {"message": message}


@app.post("/api/auth/verify")
def verify_wallet_login(request: WalletVerifyInput):
    try:
        address = Web3.to_checksum_address(request.address)
        recovered = Account.recover_message(
            encode_defunct(text=request.message), signature=request.signature
        )
        recovered = Web3.to_checksum_address(recovered)
    except (ValueError, TypeError):
        raise HTTPException(status_code=400, detail="Invalid wallet signature.")

    if recovered.lower() != address.lower():
        raise HTTPException(status_code=401, detail="Signature does not match this wallet.")

    now = int(datetime.now(timezone.utc).timestamp())
    DATA_DIR.mkdir(exist_ok=True)
    with sqlite3.connect(DB_PATH) as connection:
        connection.execute("BEGIN IMMEDIATE")
        row = connection.execute(
            "SELECT nonce FROM auth_challenges "
            "WHERE address = ? AND message = ? AND used = 0 AND expires_at > ?",
            (address, request.message, now),
        ).fetchone()
        if row is None:
            connection.rollback()
            raise HTTPException(
                status_code=401,
                detail="Sign-in request expired or already used. Request a new one.",
            )
        cursor = connection.execute(
            "UPDATE auth_challenges SET used = 1 WHERE nonce = ? AND used = 0",
            (row[0],),
        )
        if cursor.rowcount != 1:
            connection.rollback()
            raise HTTPException(status_code=401, detail="Sign-in request was already used.")
        connection.commit()

    user = WALLET_USERS_BY_ADDRESS.get(address.lower())
    if user is None:
        raise HTTPException(status_code=403, detail="This wallet is not configured for sign-in.")
    return create_login_token(user["username"])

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
    wallet_address = payload.get("wallet_address")
    user = WALLET_USERS_BY_USERNAME.get(username) if isinstance(username, str) else None

    if (
        user is None
        or user["role"] != role
        or not isinstance(wallet_address, str)
        or user["wallet_address"].lower() != wallet_address.lower()
    ):
        raise HTTPException(status_code=401, detail="Invalid login.")

    return dict(user)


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
                key_nonce BLOB,
                wrapped_key BLOB,
                key_version TEXT,
                salt BLOB NOT NULL,
                fingerprint BLOB,
                registered INTEGER NOT NULL DEFAULT 1,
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
        if "fingerprint" not in columns:
            connection.execute("ALTER TABLE records ADD COLUMN fingerprint BLOB")
        if "registered" not in columns:
            connection.execute(
                "ALTER TABLE records "
                "ADD COLUMN registered INTEGER NOT NULL DEFAULT 1"
            )
        if "key_nonce" not in columns:
            connection.execute("ALTER TABLE records ADD COLUMN key_nonce BLOB")
        if "wrapped_key" not in columns:
            connection.execute("ALTER TABLE records ADD COLUMN wrapped_key BLOB")
        if "key_version" not in columns:
            connection.execute("ALTER TABLE records ADD COLUMN key_version TEXT")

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

        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS auth_challenges (
                nonce TEXT PRIMARY KEY,
                address TEXT NOT NULL,
                message TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                used INTEGER NOT NULL DEFAULT 0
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
        "SELECT owner_username, registered FROM records WHERE record_id = ?",
        (normalized_id,),
    )
    if (
        row is None
        or row["owner_username"] != username
        or not row["registered"]
    ):
        # Return the same response for missing and non-owned IDs.
        raise HTTPException(status_code=404, detail="Record not found")
    return normalized_id


def resolve_doctor_address(address: str | None) -> str:
    if not address:
        return DOCTOR_ADDRESS
    try:
        normalized = Web3.to_checksum_address(address)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid doctor wallet address.")
    user = WALLET_USERS_BY_ADDRESS.get(normalized.lower())
    if user is None or user["role"] != "doctor":
        raise HTTPException(status_code=400, detail="Choose an enrolled doctor wallet.")
    return normalized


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


class RecordConfirmationInput(BaseModel):
    record_id: str
    transaction_hash: str = Field(pattern=r"^0x[0-9a-fA-F]{64}$")


class AccessInput(BaseModel):
    record_id: str
    purpose: str = Field(min_length=1, max_length=80)
    doctor_address: str | None = None


class AccessConfirmationInput(AccessInput):
    transaction_hash: str = Field(pattern=r"^0x[0-9a-fA-F]{64}$")


class GrantInput(AccessInput):
    expires_in_hours: int = Field(default=24, ge=1, le=720)


@app.get("/")
def home():
    return {"message": "Healthcare Consent API is running"}


@app.get("/api/health")
def health():
    connected = web3.is_connected()
    patients = [
        user for user in WALLET_USERS_BY_ADDRESS.values() if user["role"] == "patient"
    ]
    doctors = [
        user for user in WALLET_USERS_BY_ADDRESS.values() if user["role"] == "doctor"
    ]
    return {
        "api": "running",
        "blockchain_connected": connected,
        "chain_id": web3.eth.chain_id if connected else None,
        "contract_address": CONTRACT_ADDRESS,
        "patient_address": PATIENT_ADDRESS,
        "doctor_address": DOCTOR_ADDRESS,
        "patient_addresses": [user["wallet_address"] for user in patients],
        "doctors": [
            {"username": user["username"], "address": user["wallet_address"]}
            for user in doctors
        ],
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

    nonce, ciphertext, key_nonce, wrapped_key, key_version = encrypt_record(
        record_bytes, plaintext
    )
    salt = secrets.token_bytes(16)
    fingerprint = hashlib.sha256(salt + plaintext).digest()

    db_write(
        """
        INSERT INTO records
            (record_id, patient_id, owner_username, resource_type, nonce, ciphertext, key_nonce, wrapped_key, key_version, salt, fingerprint, registered, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
        """,
        (
            record_id,
            patient_id,
            user["username"],
            resource_type,
            nonce,
            ciphertext,
            key_nonce,
            wrapped_key,
            key_version,
            salt,
            fingerprint,
            datetime.now(timezone.utc).isoformat(),
        ),
    )

    return {
        "record_id": record_id,
        "resource_type": resource_type,
        "fingerprint": Web3.to_hex(fingerprint),
        "status": "awaiting_wallet_registration",
        "storage": "encrypted local SQLite",
    }


@app.post("/api/records/confirm")
def confirm_record_registration(
    request: RecordConfirmationInput,
    user: dict = Depends(require_role("patient")),
):
    require_chain()
    record_id = Web3.to_hex(parse_record_id(request.record_id))
    row = db_one(
        "SELECT * FROM records WHERE record_id = ? AND owner_username = ?",
        (record_id, user["username"]),
    )
    if row is None:
        raise HTTPException(status_code=404, detail="Pending record not found")

    try:
        receipt = web3.eth.get_transaction_receipt(request.transaction_hash)
    except Exception:
        raise HTTPException(
            status_code=409,
            detail="The wallet transaction is not mined yet. Wait briefly and retry.",
        )

    if receipt["status"] != 1:
        raise HTTPException(status_code=409, detail="The registration transaction failed")
    if (
        not receipt.get("to")
        or Web3.to_checksum_address(receipt["to"]) != CONTRACT_ADDRESS
        or receipt["from"].lower() != user["wallet_address"].lower()
    ):
        raise HTTPException(
            status_code=400,
            detail="Transaction must register this record from the patient wallet used for sign-in.",
        )

    try:
        events = contract.events.RecordRegistered().process_receipt(receipt)
    except Exception:
        events = []

    expected_record_id = parse_record_id(record_id)
    expected_fingerprint = bytes(row["fingerprint"] or b"")
    matching_event = next(
        (
            event
            for event in events
            if bytes(event["args"]["recordId"]) == expected_record_id
            and event["args"]["patient"].lower() == user["wallet_address"].lower()
            and bytes(event["args"]["fingerprint"]) == expected_fingerprint
        ),
        None,
    )
    if matching_event is None:
        raise HTTPException(
            status_code=400,
            detail="The transaction does not contain the expected record registration.",
        )

    db_write(
        "UPDATE records SET registered = 1 WHERE record_id = ? AND owner_username = ?",
        (record_id, user["username"]),
    )
    tx_hash = Web3.to_hex(receipt["transactionHash"])
    add_audit(record_id, "record_registered", True, "registered", tx_hash)

    return {
        "record_id": record_id,
        "status": "registered",
        "transaction_hash": tx_hash,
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
            "FROM records WHERE owner_username = ? AND registered = 1 ORDER BY created_at DESC",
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
    purpose = request.purpose.strip()
    doctor_address = resolve_doctor_address(request.doctor_address)
    latest_block = web3.eth.get_block("latest")
    expires_at = int(latest_block["timestamp"]) + request.expires_in_hours * 3600

    return {
        "status": "ready",
        "record_id": record_id,
        "purpose": purpose,
        "doctor": doctor_address,
        "expires_at": expires_at,
    }


@app.post("/api/consents/revoke")
def revoke_consent(request: AccessInput, user: dict = Depends(require_role("patient"))):
    require_chain()
    record_id = require_patient_owns_record(request.record_id, user["username"])
    doctor_address = resolve_doctor_address(request.doctor_address)
    return {
        "status": "ready",
        "record_id": record_id,
        "purpose": request.purpose.strip(),
        "doctor": doctor_address,
    }


@app.get("/api/consents/status")
def get_consent_status(
    record_id: str,
    purpose: str,
    doctor_address: str | None = None,
    user: dict = Depends(get_current_user),
):
    """Report the latest consent decision from contract events."""
    require_chain()
    record_bytes = parse_record_id(record_id)
    record_id = Web3.to_hex(record_bytes)
    purpose_text = purpose.strip()
    if not purpose_text:
        raise HTTPException(status_code=400, detail="Purpose is required")

    target_doctor = (
        user["wallet_address"]
        if user["role"] == "doctor"
        else resolve_doctor_address(doctor_address)
    )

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
                and args["doctor"].lower() == target_doctor.lower()
                and bytes(args["purpose"]) == bytes(purpose_hash)
            ):
                relevant_events.append((log, event_name))

    if not relevant_events:
        return {
            "record_id": record_id,
            "purpose": purpose_text,
            "doctor": target_doctor,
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
        "doctor": target_doctor,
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
def request_access(
    request: AccessConfirmationInput,
    user: dict = Depends(require_role("doctor")),
):
    require_chain()
    record_bytes = parse_record_id(request.record_id)
    purpose = request.purpose.strip()
    if not purpose:
        raise HTTPException(status_code=400, detail="Purpose is required")
    purpose_hash = Web3.keccak(text=purpose)
    record_id = Web3.to_hex(record_bytes)

    row = db_one(
        "SELECT * FROM records WHERE record_id = ? AND registered = 1",
        (record_id,),
    )
    if row is None:
        raise HTTPException(status_code=404, detail="Record not found")

    try:
        receipt = web3.eth.get_transaction_receipt(request.transaction_hash)
    except Exception:
        raise HTTPException(
            status_code=409,
            detail="The wallet transaction is not mined yet. Wait briefly and retry.",
        )

    if receipt["status"] != 1:
        raise HTTPException(status_code=409, detail="The access transaction failed")
    if (
        not receipt.get("to")
        or Web3.to_checksum_address(receipt["to"]) != CONTRACT_ADDRESS
        or receipt["from"].lower() != user["wallet_address"].lower()
    ):
        raise HTTPException(
            status_code=400,
            detail="Transaction must request access from the configured doctor wallet.",
        )

    try:
        events = contract.events.AccessAttempted().process_receipt(receipt)
    except Exception:
        events = []

    matching_event = next(
        (
            event
            for event in events
            if bytes(event["args"]["recordId"]) == record_bytes
            and event["args"]["doctor"].lower() == user["wallet_address"].lower()
            and bytes(event["args"]["purpose"]) == bytes(purpose_hash)
        ),
        None,
    )
    if matching_event is None:
        raise HTTPException(
            status_code=400,
            detail="The transaction does not contain the expected access request.",
        )

    tx_hash = Web3.to_hex(receipt["transactionHash"])
    if not matching_event["args"]["allowed"]:
        add_audit(record_id, "access_denied", False, "no active consent", tx_hash)
        raise HTTPException(status_code=403, detail="No active consent; denial logged")

    try:
        plaintext = decrypt_record(record_bytes, row)
    except Exception:
        add_audit(record_id, "access_denied", False, "decryption failed", tx_hash)
        raise HTTPException(status_code=409, detail="Record could not be decrypted")

    stored_fingerprint = contract.functions.getFingerprint(record_bytes).call()
    actual_fingerprint = hashlib.sha256(bytes(row["salt"]) + plaintext).digest()

    if actual_fingerprint != stored_fingerprint:
        add_audit(record_id, "access_denied", False, "fingerprint mismatch", tx_hash)
        raise HTTPException(status_code=409, detail="Integrity check failed; record blocked")

    add_audit(record_id, "access_allowed", True, purpose, tx_hash)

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
                if args["doctor"].lower() == user["wallet_address"].lower():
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
                if local_entry and local_entry["action"] == "access_denied":
                    allowed = False
                    action = "access_denied"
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
