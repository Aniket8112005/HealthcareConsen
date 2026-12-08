import { expect } from "chai";
import { network } from "hardhat";

const { ethers } = await network.create();

describe("PatientConsent access control", function () {
  async function deployFixture() {
    const [patient, doctor, otherDoctor] = await ethers.getSigners();
    const consent = await ethers.deployContract("PatientConsent");
    const recordId = ethers.id("synthetic-record-1");
    const fingerprint = ethers.id("synthetic-fingerprint-1");
    const treatment = ethers.id("Treatment");

    await consent.connect(patient).registerRecord(recordId, fingerprint);

    return { consent, patient, doctor, otherDoctor, recordId, fingerprint, treatment };
  }

  async function futureExpiry(secondsFromNow = 3600) {
    const block = await ethers.provider.getBlock("latest");
    if (!block) throw new Error("Could not read the latest block.");
    return BigInt(block.timestamp + secondsFromNow);
  }

  it("lets the patient register a record and rejects duplicate IDs", async function () {
    const { consent, patient, recordId, fingerprint } = await deployFixture();

    expect(await consent.getFingerprint(recordId)).to.equal(fingerprint);
    await expect(
      consent.connect(patient).registerRecord(recordId, ethers.id("another-fingerprint")),
    ).to.be.revertedWith("Record already registered");
  });

  it("rejects empty record IDs and fingerprints", async function () {
    const [patient] = await ethers.getSigners();
    const consent = await ethers.deployContract("PatientConsent");

    await expect(
      consent.connect(patient).registerRecord(ethers.ZeroHash, ethers.id("fingerprint")),
    ).to.be.revertedWith("Record ID is required");
    await expect(
      consent.connect(patient).registerRecord(ethers.id("record"), ethers.ZeroHash),
    ).to.be.revertedWith("Fingerprint is required");
  });

  it("allows only the patient who owns a record to grant or revoke consent", async function () {
    const { consent, patient, doctor, otherDoctor, recordId, treatment } = await deployFixture();
    const expiry = await futureExpiry();

    await expect(
      consent.connect(doctor).grantConsent(recordId, doctor.address, treatment, expiry),
    ).to.be.revertedWith("Only the patient can grant");

    await consent.connect(patient).grantConsent(recordId, doctor.address, treatment, expiry);
    await expect(
      consent.connect(otherDoctor).revokeConsent(recordId, doctor.address, treatment),
    ).to.be.revertedWith("Only the patient can revoke");
  });

  it("allows access only to the approved doctor and purpose", async function () {
    const { consent, patient, doctor, otherDoctor, recordId, treatment } = await deployFixture();
    const expiry = await futureExpiry();
    const research = ethers.id("Research");

    await consent.connect(patient).grantConsent(recordId, doctor.address, treatment, expiry);

    expect(await consent.hasActiveConsent(recordId, doctor.address, treatment)).to.equal(true);
    expect(await consent.hasActiveConsent(recordId, otherDoctor.address, treatment)).to.equal(false);
    expect(await consent.hasActiveConsent(recordId, doctor.address, research)).to.equal(false);

    await expect(consent.connect(doctor).requestAccess(recordId, treatment))
      .to.emit(consent, "AccessAttempted")
      .withArgs(recordId, doctor.address, treatment, true, (value: bigint) => value > 0n);

    await expect(consent.connect(otherDoctor).requestAccess(recordId, treatment))
      .to.emit(consent, "AccessAttempted")
      .withArgs(recordId, otherDoctor.address, treatment, false, (value: bigint) => value > 0n);
  });

  it("denies access after the patient revokes consent", async function () {
    const { consent, patient, doctor, recordId, treatment } = await deployFixture();
    const expiry = await futureExpiry();

    await consent.connect(patient).grantConsent(recordId, doctor.address, treatment, expiry);
    await consent.connect(patient).revokeConsent(recordId, doctor.address, treatment);

    expect(await consent.hasActiveConsent(recordId, doctor.address, treatment)).to.equal(false);
    await expect(consent.connect(doctor).requestAccess(recordId, treatment))
      .to.emit(consent, "AccessAttempted")
      .withArgs(recordId, doctor.address, treatment, false, (value: bigint) => value > 0n);
  });

  it("denies access after consent expires", async function () {
    const { consent, patient, doctor, recordId, treatment } = await deployFixture();
    const expiry = await futureExpiry(10);

    await consent.connect(patient).grantConsent(recordId, doctor.address, treatment, expiry);
    await ethers.provider.send("evm_increaseTime", [11]);
    await ethers.provider.send("evm_mine", []);

    expect(await consent.hasActiveConsent(recordId, doctor.address, treatment)).to.equal(false);
    await expect(consent.connect(doctor).requestAccess(recordId, treatment))
      .to.emit(consent, "AccessAttempted")
      .withArgs(recordId, doctor.address, treatment, false, (value: bigint) => value > 0n);
  });

  it("rejects consent with a zero doctor, zero purpose, or past expiry", async function () {
    const { consent, patient, doctor, recordId, treatment } = await deployFixture();

    await expect(
      consent.connect(patient).grantConsent(recordId, ethers.ZeroAddress, treatment, await futureExpiry()),
    ).to.be.revertedWith("Doctor address is required");
    await expect(
      consent.connect(patient).grantConsent(recordId, doctor.address, ethers.ZeroHash, await futureExpiry()),
    ).to.be.revertedWith("Purpose is required");
    await expect(
      consent.connect(patient).grantConsent(recordId, doctor.address, treatment, 1n),
    ).to.be.revertedWith("Expiry must be in the future");
  });
});
