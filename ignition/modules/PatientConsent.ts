import { buildModule } from "@nomicfoundation/hardhat-ignition/modules";

export default buildModule("PatientConsentModule", (m) => {
  const patientConsent = m.contract("PatientConsent");
  return { patientConsent };
});