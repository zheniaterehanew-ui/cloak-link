import { createHash } from "node:crypto";
import {
  PAY_ADDRESS_BYTE_LENGTH,
  aesDecrypt,
  aesEncrypt,
  createUserKeyring,
  decodePayAddress,
  getPayAddressFromKeyring,
  isValidPayAddress,
  type PayAddress,
  type UserKeyring,
} from "@anomaorg/anoma-app-sdk";
import { toHex } from "@anomaorg/anoma-app-sdk/primitives";

export type BnbShieldedToken = "USDT" | "USDC" | "WBNB" | "FDUSD";

export const BNB_SHIELDED_TOKENS: Record<
  BnbShieldedToken,
  { symbol: BnbShieldedToken; decimals: number; contractAddress: string; chainId: 56 }
> = {
  USDT: {
    symbol: "USDT",
    decimals: 18,
    contractAddress: "0x55d398326f99059fF775485246999027B3197955",
    chainId: 56,
  },
  USDC: {
    symbol: "USDC",
    decimals: 18,
    contractAddress: "0x8AC76a51cc950d9822D68b83fE1Ad97B32Cd580d",
    chainId: 56,
  },
  WBNB: {
    symbol: "WBNB",
    decimals: 18,
    contractAddress: "0xbb4CdB9CBd36B01bD1cBaEBF2De08d9173bc095c",
    chainId: 56,
  },
  FDUSD: {
    symbol: "FDUSD",
    decimals: 18,
    contractAddress: "0xc5f0f7b66764F6ec8C8Dff7BA683102295E16409",
    chainId: 56,
  },
};

export interface InspectedPayAddress {
  valid: boolean;
  byteLength: number;
  expectedByteLength: number;
  authorityPublicKeyHex?: string;
  discoveryPublicKeyHex?: string;
  encryptionPublicKeyHex?: string;
  nullifierKeyCommitmentHex?: string;
  error?: string;
}

/**
 * Generates a fresh AnomaPay UserKeyring and its 135-byte CRC32-protected PayAddress
 * using the official @anomaorg/anoma-app-sdk.
 */
export function generateAnomaIdentity(): {
  keyring: UserKeyring;
  payAddress: PayAddress;
  inspection: InspectedPayAddress;
} {
  const keyring = createUserKeyring();
  const payAddress = getPayAddressFromKeyring(keyring);
  return {
    keyring,
    payAddress,
    inspection: inspectPayAddress(payAddress),
  };
}

/**
 * Validates and decodes an AnomaPay 135-byte Base64URL + CRC32 PayAddress using @anomaorg/anoma-app-sdk.
 */
export function inspectPayAddress(raw: string): InspectedPayAddress {
  const trimmed = raw.trim();
  if (!isValidPayAddress(trimmed)) {
    return {
      valid: false,
      byteLength: Buffer.from(trimmed, "base64url").length,
      expectedByteLength: PAY_ADDRESS_BYTE_LENGTH,
      error: "Invalid AnomaPay PayAddress (failed 135-byte structure or CRC32 checksum verification).",
    };
  }
  const decoded = decodePayAddress(trimmed as PayAddress);
  return {
    valid: true,
    byteLength: PAY_ADDRESS_BYTE_LENGTH,
    expectedByteLength: PAY_ADDRESS_BYTE_LENGTH,
    authorityPublicKeyHex: toHex(decoded.authorityPublicKey),
    discoveryPublicKeyHex: toHex(decoded.discoveryPublicKey),
    encryptionPublicKeyHex: toHex(decoded.encryptionPublicKey),
    nullifierKeyCommitmentHex: toHex(decoded.nullifierKeyCommitment),
  };
}

export interface CloakPayLinkPayload {
  v: 1;
  network: "bsc";
  chainId: 56;
  payAddress: string;
  token: BnbShieldedToken;
  amount: string;
  label: string;
  memo?: string;
}

export function encodeCloakPayLink(
  payload: Omit<CloakPayLinkPayload, "v" | "network" | "chainId">,
  baseUrl = "https://zheniaterehanew-ui.github.io/cloak-link/"
): { url: string; encodedToken: string; payload: CloakPayLinkPayload } {
  const check = inspectPayAddress(payload.payAddress);
  if (!check.valid) {
    throw new Error(check.error ?? "Invalid AnomaPay PayAddress.");
  }
  if (!/^\d+(\.\d{1,18})?$/.test(payload.amount.trim()) || Number(payload.amount) <= 0) {
    throw new Error(`Invalid payment amount "${payload.amount}".`);
  }
  const full: CloakPayLinkPayload = {
    v: 1,
    network: "bsc",
    chainId: 56,
    payAddress: payload.payAddress.trim(),
    token: payload.token,
    amount: payload.amount.trim(),
    label: payload.label.trim().slice(0, 80),
    memo: payload.memo?.trim().slice(0, 200) || undefined,
  };
  const encodedToken = Buffer.from(JSON.stringify(full), "utf8").toString("base64url");
  return {
    url: `${baseUrl}#pay=${encodedToken}`,
    encodedToken,
    payload: full,
  };
}

export function decodeCloakPayLink(urlOrToken: string): CloakPayLinkPayload {
  const trimmed = urlOrToken.trim();
  const idx = trimmed.indexOf("#pay=");
  const token = idx >= 0 ? trimmed.slice(idx + 5) : trimmed;
  const parsed = JSON.parse(Buffer.from(token, "base64url").toString("utf8")) as CloakPayLinkPayload;
  if (parsed.v !== 1 || !inspectPayAddress(parsed.payAddress).valid) {
    throw new Error("Invalid or tampered CloakLink payment link.");
  }
  return parsed;
}

export interface ShieldedPayrollRecipient {
  label: string;
  payAddress: string;
  weight: number;
}

export interface ShieldedPayrollAllocation {
  label: string;
  payAddress: string;
  weight: number;
  amount: string;
  atomicUnits: string;
  crc32Verified: boolean;
}

export interface ShieldedPayrollPlan {
  token: BnbShieldedToken;
  tokenContract: string;
  totalAmount: string;
  totalAtomicUnits: string;
  recipients: ShieldedPayrollAllocation[];
  planSha256: string;
}

export function parseTokenAtomic(input: string, decimals: number): bigint {
  const s = input.trim();
  if (!new RegExp(`^\\d+(\\.\\d{1,${decimals}})?$`).test(s)) {
    throw new Error(`Invalid token amount "${input}".`);
  }
  const [w = "0", f = ""] = s.split(".");
  const val = BigInt(w) * 10n ** BigInt(decimals) + BigInt(f.padEnd(decimals, "0"));
  if (val <= 0n) throw new Error("Amount must be strictly positive.");
  return val;
}

export function formatTokenAtomic(val: bigint, decimals: number, maxDecimals = 6): string {
  const scale = 10n ** BigInt(decimals);
  const w = val / scale;
  const f = (val % scale).toString().padStart(decimals, "0").slice(0, maxDecimals).replace(/0+$/, "");
  return f ? `${w}.${f}` : w.toString();
}

export function buildShieldedPayrollPlan(params: {
  token: BnbShieldedToken;
  totalAmount: string;
  recipients: ShieldedPayrollRecipient[];
}): ShieldedPayrollPlan {
  if (!params.recipients.length) throw new Error("At least one recipient is required.");
  const tokenCfg = BNB_SHIELDED_TOKENS[params.token];
  const totalAtomic = parseTokenAtomic(params.totalAmount, tokenCfg.decimals);

  let totalWeight = 0n;
  for (const r of params.recipients) {
    const check = inspectPayAddress(r.payAddress);
    if (!check.valid) {
      throw new Error(`Recipient "${r.label}" has an invalid AnomaPay PayAddress.`);
    }
    if (!Number.isSafeInteger(r.weight) || r.weight <= 0) {
      throw new Error(`Recipient "${r.label}" must have a positive integer weight.`);
    }
    totalWeight += BigInt(r.weight);
  }

  const base = params.recipients.map((r, idx) => {
    const num = totalAtomic * BigInt(r.weight);
    return { idx, ...r, atomic: num / totalWeight, rem: num % totalWeight };
  });
  let leftover = totalAtomic - base.reduce((a, x) => a + x.atomic, 0n);
  [...base]
    .sort((a, b) => (b.rem > a.rem ? 1 : b.rem < a.rem ? -1 : a.idx - b.idx))
    .forEach((x) => {
      if (leftover > 0n) {
        x.atomic += 1n;
        leftover -= 1n;
      }
    });

  const recipients: ShieldedPayrollAllocation[] = base.map((x) => ({
    label: x.label,
    payAddress: x.payAddress.trim(),
    weight: x.weight,
    amount: formatTokenAtomic(x.atomic, tokenCfg.decimals, 8),
    atomicUnits: x.atomic.toString(),
    crc32Verified: true,
  }));

  const body = {
    token: params.token,
    tokenContract: tokenCfg.contractAddress,
    totalAmount: formatTokenAtomic(totalAtomic, tokenCfg.decimals, 8),
    totalAtomicUnits: totalAtomic.toString(),
    recipients,
  };
  const planSha256 = createHash("sha256").update(JSON.stringify(body)).digest("hex");
  return { ...body, planSha256 };
}

/**
 * Encrypts a ShieldedPayrollPlan using the official @anomaorg/anoma-app-sdk AES-GCM cipher
 * keyed by the user's AnomaPay storageKey so sensitive payroll rosters never sit in plaintext.
 */
export async function encryptPayrollReceipt(
  plan: ShieldedPayrollPlan,
  storageKey: Uint8Array<ArrayBuffer>
): Promise<string> {
  return aesEncrypt(storageKey, JSON.stringify(plan));
}

export async function decryptPayrollReceipt(
  encryptedHex: string,
  storageKey: Uint8Array<ArrayBuffer>
): Promise<ShieldedPayrollPlan> {
  const json = await aesDecrypt(storageKey, encryptedHex);
  return JSON.parse(json) as ShieldedPayrollPlan;
}
