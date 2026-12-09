"""Backend security regression tests using an isolated temporary SQLite database."""

import base64
import asyncio
import json
import os
import secrets
import sqlite3
import tempfile
import unittest
from pathlib import Path
from urllib.parse import urlencode

from eth_account import Account
from eth_account.messages import encode_defunct
from cryptography.exceptions import InvalidTag
from fastapi import HTTPException
from fastapi.security import HTTPAuthorizationCredentials


_test_data = tempfile.TemporaryDirectory(
    prefix="careledger-security-tests-", ignore_cleanup_errors=True
)
os.environ.update(
    {
        "CARELEDGER_DATA_DIR": str(Path(_test_data.name) / "data"),
        "JWT_SECRET_KEY": "test-only-secret-do-not-use-outside-tests",
        "CONTRACT_ADDRESS": "0x5FbDB2315678afecb367f032d93F642f64180aa3",
        "PATIENT_WALLET_ADDRESS": "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
        "DOCTOR_WALLET_ADDRESS": "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
        "ADDITIONAL_PATIENT_WALLET_ADDRESSES": "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC",
        "ADDITIONAL_DOCTOR_WALLET_ADDRESSES": "0x90F79bf6EB2c4f870365E785982E1f101E93b906",
        "DEMO_PATIENT_PASSWORD": "test-patient-password",
        "DEMO_DOCTOR_PASSWORD": "test-doctor-password",
        "RECORD_ENCRYPTION_KEY_ID": "v1",
        "RECORD_ENCRYPTION_PREVIOUS_KEYS": "{}",
        "RECORD_ENCRYPTION_LEGACY_KEY_ID": "v1",
        "RECORD_ENCRYPTION_KEY": base64.urlsafe_b64encode(
            b"0123456789abcdef0123456789abcdef"
        ).decode(),
    }
)

import main  # noqa: E402  (environment must be configured before importing the app)
import rotate_record_keys  # noqa: E402
import restore_database_backup  # noqa: E402


def call_api(method, path, *, body=None, token=None):
    """Send a real ASGI HTTP request without requiring an external test client."""
    raw_body = json.dumps(body).encode("utf-8") if body is not None else b""
    request_messages = [
        {"type": "http.request", "body": raw_body, "more_body": False}
    ]
    response_messages = []

    async def receive():
        if request_messages:
            return request_messages.pop(0)
        await asyncio.Event().wait()

    async def send(message):
        response_messages.append(message)

    headers = [(b"host", b"testserver")]
    if body is not None:
        headers.append((b"content-type", b"application/json"))
    if token:
        headers.append((b"authorization", f"Bearer {token}".encode("ascii")))

    path_only, separator, query = path.partition("?")
    scope = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path_only,
        "raw_path": path_only.encode("ascii"),
        "query_string": query.encode("ascii") if separator else b"",
        "root_path": "",
        "headers": headers,
        "server": ("testserver", 80),
        "client": ("127.0.0.1", 12345),
    }

    asyncio.run(main.app(scope, receive, send))
    start = next(message for message in response_messages if message["type"] == "http.response.start")
    response_body = b"".join(
        message.get("body", b"")
        for message in response_messages
        if message["type"] == "http.response.body"
    )
    return start["status"], json.loads(response_body) if response_body else None


class AuthenticationSecurityTests(unittest.TestCase):
    def setUp(self):
        self.patient = main.WALLET_USERS_BY_USERNAME["patient"]
        self.doctor = main.WALLET_USERS_BY_USERNAME["doctor"]

    def credentials_for(self, username, **overrides):
        user = main.WALLET_USERS_BY_USERNAME[username]
        payload = {
            "sub": user["username"],
            "role": user["role"],
            "wallet_address": user["wallet_address"],
            "exp": main.datetime.now(main.timezone.utc)
            + main.timedelta(minutes=5),
        }
        payload.update(overrides)
        token = main.jwt.encode(payload, main.JWT_SECRET_KEY, algorithm=main.JWT_ALGORITHM)
        return HTTPAuthorizationCredentials(scheme="Bearer", credentials=token)

    def test_valid_token_resolves_to_configured_patient_identity(self):
        credentials = self.credentials_for("patient")
        self.assertEqual(main.get_current_user(credentials), self.patient)

    def test_token_cannot_claim_a_different_role(self):
        credentials = self.credentials_for("patient", role="doctor")
        with self.assertRaises(HTTPException) as raised:
            main.get_current_user(credentials)
        self.assertEqual(raised.exception.status_code, 401)

    def test_token_cannot_claim_a_different_wallet(self):
        credentials = self.credentials_for(
            "patient", wallet_address=self.doctor["wallet_address"]
        )
        with self.assertRaises(HTTPException) as raised:
            main.get_current_user(credentials)
        self.assertEqual(raised.exception.status_code, 401)

    def test_doctor_cannot_pass_patient_role_guard(self):
        with self.assertRaises(HTTPException) as raised:
            main.require_role("patient")(self.doctor)
        self.assertEqual(raised.exception.status_code, 403)

    def test_wallet_signature_challenge_is_one_time(self):
        account = Account.create()
        address = Account.from_key(account.key).address
        account_key = account.key.hex()
        main.register_wallet(address, "test_wallet_user", "patient", "PTST")
        main.WALLET_USERS_BY_USERNAME["test_wallet_user"] = (
            main.WALLET_USERS_BY_ADDRESS[address.lower()]
        )
        try:
            challenge = main.create_wallet_challenge(
                main.WalletChallengeInput(address=address)
            )
            signature = Account.sign_message(
                encode_defunct(text=challenge["message"]), private_key=account_key
            ).signature.hex()
            request = main.WalletVerifyInput(
                address=address,
                message=challenge["message"],
                signature=signature,
            )

            result = main.verify_wallet_login(request)
            self.assertEqual(result["username"], "test_wallet_user")
            with self.assertRaises(HTTPException) as raised:
                main.verify_wallet_login(request)
            self.assertEqual(raised.exception.status_code, 401)
        finally:
            main.WALLET_USERS_BY_ADDRESS.pop(address.lower(), None)
            main.WALLET_USERS_BY_USERNAME.pop("test_wallet_user", None)


class RecordOwnershipSecurityTests(unittest.TestCase):
    def setUp(self):
        self.patient_record = "0x" + "11" * 32
        self.patient2_record = "0x" + "22" * 32
        self.unregistered_record = "0x" + "33" * 32
        with sqlite3.connect(main.DB_PATH) as connection:
            connection.execute(
                "INSERT OR REPLACE INTO records "
                "(record_id, patient_id, owner_username, resource_type, nonce, "
                "ciphertext, salt, fingerprint, registered, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (self.patient_record, "P001", "patient", "DiagnosticReport", b"n", b"c", b"s", b"f", 1, "test"),
            )
            connection.execute(
                "INSERT OR REPLACE INTO records "
                "(record_id, patient_id, owner_username, resource_type, nonce, "
                "ciphertext, salt, fingerprint, registered, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (self.patient2_record, "P002", "patient2", "DiagnosticReport", b"n", b"c", b"s", b"f", 1, "test"),
            )
            connection.execute(
                "INSERT OR REPLACE INTO records "
                "(record_id, patient_id, owner_username, resource_type, nonce, "
                "ciphertext, salt, fingerprint, registered, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (self.unregistered_record, "P001", "patient", "DiagnosticReport", b"n", b"c", b"s", b"f", 0, "test"),
            )

    def test_owner_can_use_their_registered_record(self):
        result = main.require_patient_owns_record(self.patient_record, "patient")
        self.assertEqual(result, self.patient_record)

    def test_patient_cannot_use_another_patients_record(self):
        with self.assertRaises(HTTPException) as raised:
            main.require_patient_owns_record(self.patient2_record, "patient")
        self.assertEqual(raised.exception.status_code, 404)

    def test_patient_cannot_use_unregistered_record(self):
        with self.assertRaises(HTTPException) as raised:
            main.require_patient_owns_record(self.unregistered_record, "patient")
        self.assertEqual(raised.exception.status_code, 404)

    def test_missing_and_non_owned_records_have_same_response(self):
        errors = []
        for record_id in (self.patient2_record, "0x" + "44" * 32):
            with self.assertRaises(HTTPException) as raised:
                main.require_patient_owns_record(record_id, "patient")
            errors.append((raised.exception.status_code, raised.exception.detail))
        self.assertEqual(errors[0], errors[1])


class RecordEncryptionTests(unittest.TestCase):
    def test_existing_records_table_gets_additive_key_columns(self):
        original_data_dir = main.DATA_DIR
        original_db_path = main.DB_PATH
        with tempfile.TemporaryDirectory(prefix="careledger-migration-test-") as folder:
            test_dir = Path(folder)
            main.DATA_DIR = test_dir
            main.DB_PATH = test_dir / "legacy.sqlite3"
            try:
                connection = sqlite3.connect(main.DB_PATH)
                try:
                    connection.execute(
                        "CREATE TABLE records ("
                        "record_id TEXT PRIMARY KEY, patient_id TEXT NOT NULL, "
                        "owner_username TEXT NOT NULL DEFAULT 'patient', "
                        "resource_type TEXT NOT NULL, nonce BLOB NOT NULL, "
                        "ciphertext BLOB NOT NULL, salt BLOB NOT NULL, "
                        "fingerprint BLOB, registered INTEGER NOT NULL DEFAULT 1, "
                        "created_at TEXT NOT NULL)"
                    )
                    connection.commit()
                finally:
                    connection.close()

                main.initialize_database()
                connection = sqlite3.connect(main.DB_PATH)
                try:
                    columns = {
                        row[1]
                        for row in connection.execute("PRAGMA table_info(records)")
                    }
                finally:
                    connection.close()
                self.assertIn("key_nonce", columns)
                self.assertIn("wrapped_key", columns)
                self.assertIn("key_version", columns)
            finally:
                main.DATA_DIR = original_data_dir
                main.DB_PATH = original_db_path

    def test_each_record_uses_an_independent_wrapped_data_key(self):
        first_id = bytes.fromhex("51" * 32)
        second_id = bytes.fromhex("52" * 32)
        plaintext = b'{"resourceType":"DiagnosticReport"}'

        first_envelope = main.encrypt_record(first_id, plaintext)
        second_envelope = main.encrypt_record(second_id, plaintext)

        self.assertNotEqual(first_envelope[3], second_envelope[3])
        self.assertEqual(
            main.decrypt_record(first_id, {
                "nonce": first_envelope[0],
                "ciphertext": first_envelope[1],
                "key_nonce": first_envelope[2],
                "wrapped_key": first_envelope[3],
                "key_version": first_envelope[4],
            }),
            plaintext,
        )
        self.assertEqual(
            main.decrypt_record(second_id, {
                "nonce": second_envelope[0],
                "ciphertext": second_envelope[1],
                "key_nonce": second_envelope[2],
                "wrapped_key": second_envelope[3],
                "key_version": second_envelope[4],
            }),
            plaintext,
        )

    def test_envelope_is_bound_to_its_record_id(self):
        record_id = bytes.fromhex("61" * 32)
        other_record_id = bytes.fromhex("62" * 32)
        nonce, ciphertext, key_nonce, wrapped_key, key_version = main.encrypt_record(
            record_id, b"synthetic record"
        )

        with self.assertRaises(InvalidTag):
            main.decrypt_record(other_record_id, {
                "nonce": nonce,
                "ciphertext": ciphertext,
                "key_nonce": key_nonce,
                "wrapped_key": wrapped_key,
                "key_version": key_version,
            })

    def test_legacy_records_encrypted_with_master_key_remain_readable(self):
        record_id = bytes.fromhex("71" * 32)
        plaintext = b'{"legacy":true}'
        nonce = secrets.token_bytes(12)
        row = {
            "nonce": nonce,
            "ciphertext": main.cipher.encrypt(nonce, plaintext, record_id),
            "key_nonce": None,
            "wrapped_key": None,
            "key_version": None,
        }

        self.assertEqual(main.decrypt_record(record_id, row), plaintext)

    def test_tampering_with_wrapped_data_key_is_rejected(self):
        record_id = bytes.fromhex("81" * 32)
        nonce, ciphertext, key_nonce, wrapped_key, key_version = main.encrypt_record(
            record_id, b"synthetic record"
        )
        corrupted_key = bytearray(wrapped_key)
        corrupted_key[0] ^= 1

        with self.assertRaises(InvalidTag):
            main.decrypt_record(record_id, {
                "nonce": nonce,
                "ciphertext": ciphertext,
                "key_nonce": key_nonce,
                "wrapped_key": bytes(corrupted_key),
                "key_version": key_version,
            })

    def test_rotation_dry_run_then_apply_rewraps_legacy_and_current_records(self):
        original_current_id = main.CURRENT_KEY_ID
        original_legacy_id = main.LEGACY_KEY_ID
        original_keys = main.master_keys.copy()
        original_ciphers = main.master_ciphers.copy()
        original_cipher = main.cipher
        old_key = main.master_keys[original_current_id]
        new_key = b"fedcba9876543210fedcba9876543210"
        record_plaintexts = {
            "0x" + "91" * 32: b'{"legacy":true}',
            "0x" + "92" * 32: b'{"envelope":true}',
        }

        with tempfile.TemporaryDirectory(prefix="careledger-key-rotation-") as folder:
            database = Path(folder) / "healthcare.sqlite3"
            connection = sqlite3.connect(database)
            connection.execute(
                "CREATE TABLE records (record_id TEXT PRIMARY KEY, nonce BLOB, "
                "ciphertext BLOB, key_nonce BLOB, wrapped_key BLOB, key_version TEXT)"
            )
            legacy_id = bytes.fromhex("91" * 32)
            legacy_nonce = secrets.token_bytes(12)
            connection.execute(
                "INSERT INTO records VALUES (?, ?, ?, NULL, NULL, NULL)",
                (
                    "0x" + legacy_id.hex(),
                    legacy_nonce,
                    main.master_ciphers[original_current_id].encrypt(
                        legacy_nonce, record_plaintexts["0x" + legacy_id.hex()], legacy_id
                    ),
                ),
            )
            enveloped_id = bytes.fromhex("92" * 32)
            nonce, ciphertext, key_nonce, wrapped_key, version = main.encrypt_record(
                enveloped_id, record_plaintexts["0x" + enveloped_id.hex()]
            )
            connection.execute(
                "INSERT INTO records VALUES (?, ?, ?, ?, ?, ?)",
                (
                    "0x" + enveloped_id.hex(), nonce, ciphertext,
                    key_nonce, wrapped_key, version,
                ),
            )
            connection.commit()
            connection.close()

            try:
                main.CURRENT_KEY_ID = "v2-test"
                main.LEGACY_KEY_ID = original_current_id
                main.master_keys = {
                    original_current_id: old_key,
                    "v2-test": new_key,
                }
                main.master_ciphers = {
                    key_id: main.AESGCM(key)
                    for key_id, key in main.master_keys.items()
                }
                main.cipher = main.master_ciphers[main.CURRENT_KEY_ID]

                preview = rotate_record_keys.rotate_database(database)
                self.assertEqual(preview["records_to_rotate"], 2)
                self.assertFalse(preview["backup_path"])

                result = rotate_record_keys.rotate_database(database, apply=True)
                self.assertEqual(result["records_rotated"], 2)
                self.assertTrue(Path(result["backup_path"]).is_file())

                # After successful rewrap, the retired key can be removed.
                main.master_keys = {"v2-test": new_key}
                main.master_ciphers = {"v2-test": main.AESGCM(new_key)}
                main.LEGACY_KEY_ID = "v2-test"
                connection = sqlite3.connect(database)
                try:
                    connection.row_factory = sqlite3.Row
                    rotated_rows = connection.execute(
                        "SELECT * FROM records ORDER BY record_id"
                    ).fetchall()
                finally:
                    connection.close()
                for row in rotated_rows:
                    self.assertEqual(row["key_version"], "v2-test")
                    record_id = bytes.fromhex(row["record_id"][2:])
                    self.assertEqual(
                        main.decrypt_record(record_id, row),
                        record_plaintexts[row["record_id"]],
                    )
            finally:
                main.CURRENT_KEY_ID = original_current_id
                main.LEGACY_KEY_ID = original_legacy_id
                main.master_keys = original_keys
                main.master_ciphers = original_ciphers
                main.cipher = original_cipher


class DatabaseRestoreTests(unittest.TestCase):
    @staticmethod
    def create_database(path, records):
        connection = sqlite3.connect(path)
        try:
            connection.execute(
                "CREATE TABLE records (record_id TEXT PRIMARY KEY, nonce BLOB, "
                "ciphertext BLOB, key_nonce BLOB, wrapped_key BLOB, key_version TEXT)"
            )
            for record_id, plaintext, legacy in records:
                record_bytes = bytes.fromhex(record_id[2:])
                if legacy:
                    nonce = secrets.token_bytes(12)
                    ciphertext = main.master_ciphers[main.CURRENT_KEY_ID].encrypt(
                        nonce, plaintext, record_bytes
                    )
                    values = (record_id, nonce, ciphertext, None, None, None)
                else:
                    nonce, ciphertext, key_nonce, wrapped_key, key_version = (
                        main.encrypt_record(record_bytes, plaintext)
                    )
                    values = (
                        record_id, nonce, ciphertext, key_nonce, wrapped_key, key_version
                    )
                connection.execute(
                    "INSERT INTO records VALUES (?, ?, ?, ?, ?, ?)", values
                )
            connection.commit()
        finally:
            connection.close()

    def test_restore_dry_run_and_apply_preserve_encrypted_records(self):
        with tempfile.TemporaryDirectory(
            prefix="careledger-restore-test-", ignore_cleanup_errors=True
        ) as folder:
            root = Path(folder)
            backup = root / "backup.db"
            database = root / "healthcare.db"
            old_records = [
                ("0x" + "a1" * 32, b'{"legacy":true}', True),
                ("0x" + "a2" * 32, b'{"envelope":true}', False),
            ]
            live_records = [("0x" + "b1" * 32, b'{"live":true}', False)]
            self.create_database(backup, old_records)
            self.create_database(database, live_records)

            preview = restore_database_backup.restore_backup(backup, database)
            self.assertEqual(preview["records_checked"], 2)
            self.assertFalse(preview["restored"])
            self.assertFalse(preview["rollback_snapshot_path"])

            result = restore_database_backup.restore_backup(
                backup, database, apply=True
            )
            self.assertEqual(result["records_checked"], 2)
            self.assertTrue(result["restored"])
            self.assertTrue(Path(result["rollback_snapshot_path"]).is_file())

            connection = sqlite3.connect(database)
            try:
                connection.row_factory = sqlite3.Row
                restored_rows = connection.execute(
                    "SELECT * FROM records ORDER BY record_id"
                ).fetchall()
            finally:
                connection.close()
            self.assertEqual(len(restored_rows), 2)
            for row, expected in zip(restored_rows, old_records):
                record_id = bytes.fromhex(row["record_id"][2:])
                self.assertEqual(
                    main.decrypt_record(record_id, row), expected[1]
                )

    def test_corrupt_backup_is_rejected_before_live_database_changes(self):
        with tempfile.TemporaryDirectory(
            prefix="careledger-restore-reject-", ignore_cleanup_errors=True
        ) as folder:
            root = Path(folder)
            backup = root / "corrupt-backup.db"
            database = root / "healthcare.db"
            self.create_database(
                backup, [("0x" + "c1" * 32, b'{"backup":true}', False)]
            )
            self.create_database(
                database, [("0x" + "d1" * 32, b'{"live":true}', False)]
            )
            connection = sqlite3.connect(backup)
            try:
                row = connection.execute(
                    "SELECT ciphertext FROM records"
                ).fetchone()
                corrupt_ciphertext = bytearray(row[0])
                corrupt_ciphertext[0] ^= 1
                connection.execute(
                    "UPDATE records SET ciphertext = ?", (bytes(corrupt_ciphertext),)
                )
                connection.commit()
            finally:
                connection.close()

            with self.assertRaises(InvalidTag):
                restore_database_backup.restore_backup(
                    backup, database, apply=True
                )

            connection = sqlite3.connect(database)
            try:
                live_id = connection.execute(
                    "SELECT record_id FROM records"
                ).fetchone()[0]
            finally:
                connection.close()
            self.assertEqual(live_id, "0x" + "d1" * 32)


class ApiIntegrationSecurityTests(unittest.TestCase):
    def login(self, username, password):
        status, payload = call_api(
            "POST",
            "/api/auth/login",
            body={"username": username, "password": password},
        )
        return status, payload

    def test_login_route_issues_bearer_token_and_rejects_wrong_password(self):
        status, payload = self.login("patient", "test-patient-password")
        self.assertEqual(status, 200)
        self.assertEqual(payload["role"], "patient")
        self.assertTrue(payload["access_token"])

        status, payload = self.login("patient", "wrong-password")
        self.assertEqual(status, 401)
        self.assertIn("detail", payload)

    def test_doctor_token_cannot_create_patient_record(self):
        status, payload = self.login("doctor", "test-doctor-password")
        self.assertEqual(status, 200)

        status, payload = call_api(
            "POST",
            "/api/records",
            body={
                "patient_id": "P001",
                "resource": {"resourceType": "DiagnosticReport"},
            },
            token=payload["access_token"],
        )
        self.assertEqual(status, 403)
        self.assertIn("patient demo role", payload["detail"])

    def test_patient_api_hides_another_patients_record(self):
        status, login_payload = self.login("patient", "test-patient-password")
        self.assertEqual(status, 200)
        record_id = "0x" + "22" * 32
        missing_id = "0x" + "44" * 32
        original_require_chain = main.require_chain
        main.require_chain = lambda: None
        try:
            query = urlencode({"record_id": record_id, "purpose": "Treatment"})
            denied_status, denied_payload = call_api(
                "GET", f"/api/consents/status?{query}", token=login_payload["access_token"]
            )
            missing_query = urlencode({"record_id": missing_id, "purpose": "Treatment"})
            missing_status, missing_payload = call_api(
                "GET", f"/api/consents/status?{missing_query}", token=login_payload["access_token"]
            )
        finally:
            main.require_chain = original_require_chain

        self.assertEqual((denied_status, denied_payload), (missing_status, missing_payload))
        self.assertEqual(denied_status, 404)

    def test_wallet_challenge_and_verify_routes_reject_replay(self):
        account = Account.create()
        address = Account.from_key(account.key).address
        username = "api_test_wallet"
        main.register_wallet(address, username, "patient", "PTST")
        main.WALLET_USERS_BY_USERNAME[username] = main.WALLET_USERS_BY_ADDRESS[address.lower()]
        try:
            status, challenge_payload = call_api(
                "POST", "/api/auth/challenge", body={"address": address}
            )
            self.assertEqual(status, 200)
            signature = Account.sign_message(
                encode_defunct(text=challenge_payload["message"]),
                private_key=account.key,
            ).signature.hex()
            verify_body = {
                "address": address,
                "message": challenge_payload["message"],
                "signature": signature,
            }

            status, verify_payload = call_api(
                "POST", "/api/auth/verify", body=verify_body
            )
            self.assertEqual(status, 200)
            self.assertEqual(verify_payload["username"], username)

            status, replay_payload = call_api(
                "POST", "/api/auth/verify", body=verify_body
            )
            self.assertEqual(status, 401)
            self.assertIn("already used", replay_payload["detail"])
        finally:
            main.WALLET_USERS_BY_ADDRESS.pop(address.lower(), None)
            main.WALLET_USERS_BY_USERNAME.pop(username, None)


if __name__ == "__main__":
    unittest.main()
