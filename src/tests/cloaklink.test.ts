import { describe, expect, it } from "vitest";
import {
  buildShieldedPayrollPlan,
  decodeCloakPayLink,
  decryptPayrollReceipt,
  encodeCloakPayLink,
  encryptPayrollReceipt,
  generateAnomaIdentity,
  inspectPayAddress,
} from "../core/cloaklink.js";

describe("AnomaPay SDK PayAddress Generation & CRC32 Verification", () => {
  it("generates a real 135-byte AnomaPay PayAddress and decodes all 4 cryptographic keys", () => {
    const id = generateAnomaIdentity();
    expect(id.inspection.valid).toBe(true);
    expect(id.inspection.byteLength).toBe(135);
    expect(id.inspection.authorityPublicKeyHex).toMatch(/^0x[0-9a-f]{66}$/i);
    expect(id.inspection.discoveryPublicKeyHex).toMatch(/^0x[0-9a-f]{66}$/i);
    expect(id.inspection.encryptionPublicKeyHex).toMatch(/^0x[0-9a-f]{66}$/i);
    expect(id.inspection.nullifierKeyCommitmentHex).toMatch(/^0x[0-9a-f]{64}$/i);
  });

  it("detects single-character tampering in an AnomaPay PayAddress via CRC32 checksum", () => {
    const id = generateAnomaIdentity();
    const flipped =
      (id.payAddress[0] === "A" ? "B" : "A") + id.payAddress.slice(1);
    const bad = inspectPayAddress(flipped);
    expect(bad.valid).toBe(false);
    expect(bad.error).toMatch(/CRC32|Invalid/i);
  });
});

describe("Shareable Private CloakLink Pay URLs", () => {
  it("encodes and decodes a BNB Chain shielded invoice link cleanly", () => {
    const id = generateAnomaIdentity();
    const { url } = encodeCloakPayLink({
      payAddress: id.payAddress,
      token: "USDT",
      amount: "149.99",
      label: "Private Design Invoice",
      memo: "Zero public 0x exposure",
    });
    expect(url).toContain("#pay=");
    const decoded = decodeCloakPayLink(url);
    expect(decoded.payAddress).toBe(id.payAddress);
    expect(decoded.amount).toBe("149.99");
    expect(decoded.token).toBe("USDT");
    expect(decoded.chainId).toBe(56);
  });

  it("rejects creating a Pay Link for a corrupted PayAddress", () => {
    expect(() =>
      encodeCloakPayLink({
        payAddress: "not-a-valid-anoma-pay-address",
        token: "USDC",
        amount: "50",
        label: "Bad",
      })
    ).toThrow(/Invalid AnomaPay/i);
  });
});

describe("Shielded Multi-Recipient Payroll & AES-GCM Receipt Encryption", () => {
  it("conserves exact BigInt atomic units across 3 CRC32-verified AnomaPay receivers", () => {
    const a = generateAnomaIdentity();
    const b = generateAnomaIdentity();
    const c = generateAnomaIdentity();
    const plan = buildShieldedPayrollPlan({
      token: "USDT",
      totalAmount: "1000.000001",
      recipients: [
        { label: "Alice", payAddress: a.payAddress, weight: 5000 },
        { label: "Bob", payAddress: b.payAddress, weight: 3000 },
        { label: "Carol", payAddress: c.payAddress, weight: 2000 },
      ],
    });
    const sum = plan.recipients.reduce((acc, r) => acc + BigInt(r.atomicUnits), 0n);
    expect(sum).toBe(BigInt(plan.totalAtomicUnits));
    expect(plan.recipients.every((r) => r.crc32Verified)).toBe(true);
    expect(plan.planSha256).toHaveLength(64);
  });

  it("encrypts and decrypts payroll receipts losslessly via @anomaorg/anoma-app-sdk AES-GCM", async () => {
    const treasury = generateAnomaIdentity();
    const payee = generateAnomaIdentity();
    const plan = buildShieldedPayrollPlan({
      token: "USDC",
      totalAmount: "500",
      recipients: [{ label: "Contractor", payAddress: payee.payAddress, weight: 10000 }],
    });
    const cipherHex = await encryptPayrollReceipt(plan, treasury.keyring.storageKey);
    expect(cipherHex).not.toContain("Contractor");
    const restored = await decryptPayrollReceipt(cipherHex, treasury.keyring.storageKey);
    expect(restored.planSha256).toBe(plan.planSha256);
    expect(restored.recipients[0]?.payAddress).toBe(payee.payAddress);
  });
});
