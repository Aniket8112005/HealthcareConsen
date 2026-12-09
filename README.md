# CareLedger
## Blockchain-Based Patient Consent and EHR Access Audit Demo

CareLedger is a local academic prototype that demonstrates how a patient can grant or revoke a doctor's access to a synthetic health record. The system checks permission before returning a record and records consent and access activity for review.

> **Demo only:** Use synthetic data. This prototype is not designed for real patient information or clinical use.

## Features

- Create a synthetic, FHIR-inspired diagnostic report.
- Encrypt the report and store it in local SQLite.
- Register a record fingerprint on a local Ethereum-compatible blockchain.
- Grant access to the demo doctor for a selected purpose and time limit.
- Check, expire, or revoke permission.
- Verify the record fingerprint before returning the report.
- View current-chain records and an access audit history.
- View access results in a readable summary, with transaction details available separately.
- Sign in as the configured patient or doctor by signing a short-lived, one-use MetaMask challenge.

## Architecture

- **Frontend:** React and Vite. Provides the home page and separate record, permission, and access screens.
- **Backend:** Python, FastAPI, Web3.py, and SQLite. Encrypts records, checks permissions, and communicates with the contract.
- **Smart contract:** Solidity `PatientConsent`. Stores record fingerprints and consent decisions on the local chain.
- **Storage:** Each new report is encrypted with its own random data key. SQLite stores the encrypted report and a wrapped data key; `RECORD_ENCRYPTION_KEY` protects the wrapped keys. Existing reports encrypted before this update remain readable. The blockchain stores consent decisions and record fingerprints, not the readable report.

Record data keys carry a master-key version in SQLite. The backend can temporarily keep previous master keys in its private environment configuration so records can be rewrapped during a key rotation.

## Run locally

Open separate terminals from the project folder, `D:\Solidity\HealthcareConsen`.

### First-time setup

Install Node.js, Python, and Git first. From the project folder, install the dependencies:

Copy backend/.env.example to backend/.env. After deploying the contract on your own local Hardhat chain, put that deployment’s address in CONTRACT_ADDRESS. Fill in the other values using your own local Hardhat development accounts and a locally generated encryption key. Never commit or share backend/.env.

```bash
npm install
cd frontend
npm install
cd ../backend
python -m venv .venv
source .venv/Scripts/activate
python -m pip install --upgrade pip
python -m pip install fastapi "uvicorn[standard]" web3 cryptography python-dotenv
cd ..

### 1. Start the local blockchain

```bash
npx hardhat node
```

Keep this terminal open. The local chain is held in memory and resets when the node stops.

### 2. Compile and deploy the contract

In a second terminal:

```bash
cd /d/Solidity/HealthcareConsen
npx hardhat build
npx hardhat ignition deploy ignition/modules/PatientConsent.ts --network localhost
```

Copy the deployed address printed by Ignition into `CONTRACT_ADDRESS` in `backend/.env`. Set `PATIENT_WALLET_ADDRESS` and `DOCTOR_WALLET_ADDRESS` to the public addresses for Hardhat Account #0 and Account #1 shown by `npx hardhat node`. The backend uses public addresses to verify wallet transactions; it does not need wallet private keys.

To enroll more local demo users, add their public wallet addresses as comma-separated values in `ADDITIONAL_PATIENT_WALLET_ADDRESSES` and `ADDITIONAL_DOCTOR_WALLET_ADDRESSES` in your private `backend/.env`. For example, the first extra patient becomes `patient2` with sample ID `P002`; the first extra doctor becomes `doctor2`. The next ones become `patient3`/`P003`, `doctor3`, and so on. The matching wallets must be available in MetaMask on Hardhat Local. Use only disposable local development accounts. Never put private keys in `.env.example`, source files, or GitHub; keep encryption keys, passwords, and `JWT_SECRET_KEY` private in `.env`.

If the Hardhat node stops or the computer restarts, deploy again and update `CONTRACT_ADDRESS`. Records from the previous chain session are no longer valid on the new chain. Create fresh sample records after redeployment.

### 3. Start the backend

In a third Git Bash terminal:

```bash
cd /d/Solidity/HealthcareConsen/backend
source .venv/Scripts/activate
uvicorn main:app --reload --port 8000
```

The API documentation is available at [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs).

### 4. Start the frontend

In a fourth terminal:

```bash
cd /d/Solidity/HealthcareConsen/frontend
npm run dev
```

Open the local address Vite prints, usually [http://localhost:5173/](http://localhost:5173/).

On the sign-in page, choose the patient wallet (Hardhat Account #0) or doctor wallet (Hardhat Account #1) in MetaMask and select **Sign in with MetaMask**. The wallet signs a message only; it does not send a transaction or spend gas. The demo password sign-in remains available as a fallback.

## Main API routes

| Method | Route | Purpose |
|---|---|---|
| GET | `/api/health` | Check API and blockchain connection |
| POST | `/api/records` | Encrypt and register a synthetic record |
| GET | `/api/records` | List records registered on the current chain |
| POST | `/api/consents` | Grant permission |
| GET | `/api/consents/status` | Check permission and expiry |
| POST | `/api/consents/revoke` | Revoke permission |
| POST | `/api/access` | Check permission and return the record only when allowed |
| GET | `/api/audit` | View activity and contract events |

## Automated contract checks

Run the Hardhat test suite from the project root:

```bash
npx hardhat test
```

The PatientConsent tests cover record registration, patient-only grant/revoke, doctor and purpose scoping, revoked or expired consent, and access-attempt events. They run on an isolated simulated chain and do not modify the running local Hardhat node.

## Automated backend security checks

From the `backend` folder, activate the virtual environment and run:

```bash
python -m unittest discover -s tests -v
```

These checks use temporary SQLite databases and test-only credentials. They cover HTTP login and wallet challenge routes, replay protection, role and wallet claims in login tokens, patient record ownership, envelope-key tampering, legacy-record compatibility, key rotation, backup verification and restore, and consistent responses for missing or non-owned records. They do not change the normal `backend/data/healthcare.db` or require a running Hardhat node.

## Rotate the record-encryption master key

The rotation script is a dry run unless `--apply` is supplied. Stop the backend before rotating. Keep the old key private until the rotation completes.

1. Generate a new URL-safe key in the activated backend virtual environment:

   ```bash
   python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
   ```

2. In your private `backend/.env`, set `RECORD_ENCRYPTION_KEY` to the new value and `RECORD_ENCRYPTION_KEY_ID` to a new ID, such as `v2`. Keep the former key in `RECORD_ENCRYPTION_PREVIOUS_KEYS` as a JSON object, for example `{"v1":"<old-base64-key>"}`, and set `RECORD_ENCRYPTION_LEGACY_KEY_ID=v1`. Do not paste actual keys into GitHub or chat.
3. From the `backend` folder with `.venv` activated, preview the operation:

   ```bash
   python rotate_record_keys.py
   ```

4. If the preview completes and reports the expected record count, apply it:

   ```bash
   python rotate_record_keys.py --apply
   ```

   The script creates a SQLite backup before writing and re-encrypts rows in a transaction. If any record cannot be decrypted, it stops without applying partial changes.
5. After a successful rotation, remove the former key from `RECORD_ENCRYPTION_PREVIOUS_KEYS`, set `RECORD_ENCRYPTION_LEGACY_KEY_ID` to the new ID, keep the new key and ID, then restart the backend. Retain the backup securely until you verify the app can access existing records.

## Verify and restore a database backup

Stop the backend before restoring. A restore first verifies that every encrypted record in the backup can be decrypted with the configured keyring. The default command is a dry run; applying it creates a rollback snapshot of the current database before replacing it.

For a pre-rotation backup, temporarily add its old key to `RECORD_ENCRYPTION_PREVIOUS_KEYS` and set `RECORD_ENCRYPTION_LEGACY_KEY_ID` to that old key ID. Keep the current key and ID set to the active version. Run these commands from the `backend` folder with `.venv` activated, substituting the backup filename:

```bash
python restore_database_backup.py "data/healthcare.backup-before-key-rotation-YYYYMMDD-HHMMSS.db"
python restore_database_backup.py "data/healthcare.backup-before-key-rotation-YYYYMMDD-HHMMSS.db" --apply
```

The dry run must verify the expected record count before you use `--apply`. After restoring an older key version, run the key rotation dry run and `--apply` to rewrap the restored records under the current key. Then remove the old key from the active keyring, set `RECORD_ENCRYPTION_LEGACY_KEY_ID` to the current ID, restart the backend, and verify record access. Keep the restore-created rollback snapshot until verification succeeds.

## Performance evaluation

The following five-run measurements were collected on a local Hardhat chain. Write-operation times include the local API and transaction confirmation. For five samples, the reported p95 equals the slowest observed sample; it should be treated as the observed maximum rather than a stable percentile.

| Operation | Average time | Observed maximum | Average gas |
|---|---:|---:|---:|
| Create record | 62.70 ms | 69.51 ms | 91,117 |
| Grant permission | 61.26 ms | 67.08 ms | 52,524 |
| Check permission status | 33.00 ms | 37.49 ms | — |
| Allowed access | 85.15 ms | 97.10 ms | 29,535 |
| Revoke permission | 51.76 ms | 62.49 ms | 34,785 |
| Denied access | 63.12 ms | 73.75 ms | 29,413 |

A separate 200-iteration comparison measured a temporary in-memory SQLite permission lookup at 0.0299 ms average and a local Hardhat contract view at 10.1820 ms average. The SQLite lookup is a simple local baseline; this is not an end-to-end production comparison. The blockchain view adds local RPC latency while providing a verifiable contract-based permission decision.

Detailed results are saved in `backend/data/benchmark_results.csv` and `backend/data/consent_baseline.csv`. To repeat either measurement, keep the local chain and backend running, activate the backend virtual environment, and run `python benchmark.py` or `python consent_baseline.py` from the `backend` folder.

## Limitations and safe use

- This is a local academic prototype using a Hardhat development chain, not a production network.
- Sign-in is limited to configured demo usernames/passwords or enrolled wallet addresses. There is no self-service account enrollment or production identity provider.
- Use synthetic data only. Do not enter real medical or personal information.
- The report is FHIR-inspired for demonstration; it is not validated as a complete clinical FHIR implementation.
- Local test account keys and the encryption key are for this demo only. Never reuse them with real funds or real patient data.
- The backend master encryption key can unwrap every record key. Per-record keys do not protect records from a compromised backend or master key; production use needs a managed key service, key rotation, and an independent security review.
- Local SQLite records are encrypted, but this prototype has not undergone a security audit and is not suitable for clinical use.

## Project evidence

Screenshots of the home page, saved records, permission status, access results, audit history, and benchmark output are stored in `project-evidence/`.
