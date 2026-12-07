// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract PatientConsent {
    struct HealthRecord {
        address patient;
        bytes32 fingerprint;
        uint64 createdAt;
        bool exists;
    }

    struct Consent {
        uint64 expiresAt;
        bool active;
    }

    mapping(bytes32 => HealthRecord) private records;
    mapping(bytes32 => mapping(address => mapping(bytes32 => Consent)))
        private consents;

    event RecordRegistered(
        bytes32 indexed recordId,
        address indexed patient,
        bytes32 fingerprint
    );

    event ConsentGranted(
        bytes32 indexed recordId,
        address indexed patient,
        address indexed doctor,
        bytes32 purpose,
        uint64 expiresAt
    );

    event ConsentRevoked(
        bytes32 indexed recordId,
        address indexed patient,
        address indexed doctor,
        bytes32 purpose
    );

    event AccessAttempted(
        bytes32 indexed recordId,
        address indexed doctor,
        bytes32 purpose,
        bool allowed,
        uint256 timestamp
    );

    function registerRecord(
        bytes32 recordId,
        bytes32 fingerprint
    ) external {
        require(recordId != bytes32(0), "Record ID is required");
        require(fingerprint != bytes32(0), "Fingerprint is required");
        require(!records[recordId].exists, "Record already registered");

        records[recordId] = HealthRecord({
            patient: msg.sender,
            fingerprint: fingerprint,
            createdAt: uint64(block.timestamp),
            exists: true
        });

        emit RecordRegistered(recordId, msg.sender, fingerprint);
    }

    function grantConsent(
        bytes32 recordId,
        address doctor,
        bytes32 purpose,
        uint64 expiresAt
    ) external {
        HealthRecord storage record = records[recordId];

        require(record.exists, "Record not found");
        require(record.patient == msg.sender, "Only the patient can grant");
        require(doctor != address(0), "Doctor address is required");
        require(purpose != bytes32(0), "Purpose is required");
        require(expiresAt > block.timestamp, "Expiry must be in the future");

        consents[recordId][doctor][purpose] = Consent({
            expiresAt: expiresAt,
            active: true
        });

        emit ConsentGranted(recordId, msg.sender, doctor, purpose, expiresAt);
    }

    function revokeConsent(
        bytes32 recordId,
        address doctor,
        bytes32 purpose
    ) external {
        HealthRecord storage record = records[recordId];

        require(record.exists, "Record not found");
        require(record.patient == msg.sender, "Only the patient can revoke");

        Consent storage consent = consents[recordId][doctor][purpose];
        require(consent.active, "Consent is not active");

        consent.active = false;

        emit ConsentRevoked(recordId, msg.sender, doctor, purpose);
    }

    function hasActiveConsent(
        bytes32 recordId,
        address doctor,
        bytes32 purpose
    ) public view returns (bool) {
        Consent storage consent = consents[recordId][doctor][purpose];

        return
            records[recordId].exists &&
            consent.active &&
            consent.expiresAt > block.timestamp;
    }

    function requestAccess(
        bytes32 recordId,
        bytes32 purpose
    ) external returns (bool allowed) {
        allowed = hasActiveConsent(recordId, msg.sender, purpose);

        emit AccessAttempted(
            recordId,
            msg.sender,
            purpose,
            allowed,
            block.timestamp
        );
    }

    function getFingerprint(
        bytes32 recordId
    ) external view returns (bytes32) {
        require(records[recordId].exists, "Record not found");
        return records[recordId].fingerprint;
    }
}