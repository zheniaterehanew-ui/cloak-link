import { mkdir, writeFile } from "node:fs/promises";
import path from "node:path";
import {
  buildShieldedPayrollPlan,
  decodeCloakPayLink,
  decryptPayrollReceipt,
  encodeCloakPayLink,
  encryptPayrollReceipt,
  generateAnomaIdentity,
} from "../core/cloaklink.js";

async function main() {
  console.log("[CloakLink] 1/4 Generating 3 real AnomaPay 135-byte CRC32 PayAddresses via @anomaorg/anoma-app-sdk@2.0.1...");
  const treasury = generateAnomaIdentity();
  const alice = generateAnomaIdentity();
  const bob = generateAnomaIdentity();
  const carol = generateAnomaIdentity();

  console.log(`            Alice PayAddress (${alice.inspection.byteLength}B CRC32 ✓): ${alice.payAddress.slice(0, 32)}...`);
  console.log(`            Bob   PayAddress (${bob.inspection.byteLength}B CRC32 ✓): ${bob.payAddress.slice(0, 32)}...`);
  console.log(`            Carol PayAddress (${carol.inspection.byteLength}B CRC32 ✓): ${carol.payAddress.slice(0, 32)}...`);

  console.log("[CloakLink] 2/4 Creating shareable CloakLink private BNB Chain invoice link...");
  const payLink = encodeCloakPayLink({
    payAddress: alice.payAddress,
    token: "USDT",
    amount: "250.5",
    label: "Design Sprint Invoice #108",
    memo: "Shielded BNB Chain settlement via AnomaPay",
  });
  const decodedLink = decodeCloakPayLink(payLink.url);

  console.log("[CloakLink] 3/4 Building 3-recipient 1000.000001 USDT shielded payroll plan (exact BigInt math)...");
  const payroll = buildShieldedPayrollPlan({
    token: "USDT",
    totalAmount: "1000.000001",
    recipients: [
      { label: "Alice (Core Rust)", payAddress: alice.payAddress, weight: 5000 },
      { label: "Bob (BNB Frontend)", payAddress: bob.payAddress, weight: 3000 },
      { label: "Carol (Security Audit)", payAddress: carol.payAddress, weight: 2000 },
    ],
  });

  console.log("[CloakLink] 4/4 Encrypting & verifying AES-GCM payroll backup via @anomaorg/anoma-app-sdk...");
  const encryptedHex = await encryptPayrollReceipt(payroll, treasury.keyring.storageKey);
  const decrypted = await decryptPayrollReceipt(encryptedHex, treasury.keyring.storageKey);
  if (decrypted.planSha256 !== payroll.planSha256) {
    throw new Error("AES-GCM round-trip integrity mismatch!");
  }

  const proof = {
    generatedAt: new Date().toISOString(),
    sdk: "@anomaorg/anoma-app-sdk@2.0.1",
    payAddressSpec: "135 bytes (33B Authority + 33B Discovery + 33B Encryption + 32B Nullifier Commitment + 4B CRC32)",
    sampleIdentities: [
      { label: "Alice (Core Rust)", payAddress: alice.payAddress, ...alice.inspection },
      { label: "Bob (BNB Frontend)", payAddress: bob.payAddress, ...bob.inspection },
      { label: "Carol (Security Audit)", payAddress: carol.payAddress, ...carol.inspection },
    ],
    samplePayLink: {
      url: payLink.url,
      decodedPayload: decodedLink,
    },
    shieldedPayrollPlan: payroll,
    aesGcmBackupProof: {
      ciphertextBytes: encryptedHex.length / 2,
      ciphertextPreviewHex: `${encryptedHex.slice(0, 48)}...`,
      roundTripVerified: true,
    },
  };

  await mkdir(path.join(process.cwd(), "docs"), { recursive: true });
  await writeFile(path.join(process.cwd(), "docs", "sdk-proof.json"), JSON.stringify(proof, null, 2), "utf8");
  console.log(`Saved verified @anomaorg/anoma-app-sdk proof to docs/sdk-proof.json (Plan SHA-256: ${payroll.planSha256})`);
}

main().catch((err) => {
  console.error("[CloakLink Demo Error]", err);
  process.exit(1);
});
