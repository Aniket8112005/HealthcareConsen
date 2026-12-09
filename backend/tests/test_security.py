"""Backend security regression tests using an isolated temporary SQLite database."""

import base64
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path

from eth_account import Account
from eth_account.messages import encode_defunct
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
        "RECORD_ENCRYPTION_KEY": base64.urlsafe_b64encode(
            b"0123456789abcdef0123456789abcdef"
        ).decode(),
    }
)

import main  # noqa: E402  (environment must be configured before importing the app)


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


if __name__ == "__main__":
    unittest.main()
