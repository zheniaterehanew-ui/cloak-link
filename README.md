# CloakLink

[![CI](https://github.com/zheniaterehanew-ui/cloak-link/actions/workflows/ci.yml/badge.svg)](https://github.com/zheniaterehanew-ui/cloak-link/actions/workflows/ci.yml)

**Onchain Privacy Made Easy for BNB Chain — Private Shareable Pay Links, 135-Byte CRC32 `PayAddress` Inspector, Shielded Multi-Recipient Payroll with AES-GCM Encrypted Backups, and Interactive Privacy Coach built on the official `@anomaorg/anoma-app-sdk@2.0.1`.**

Built for **BNB Privacy Hackathon — AnomaPay Track ($10,000 · Onchain Privacy Made Easy)**.

- **Live Zero-Install Browser Studio (GitHub Pages):** [https://zheniaterehanew-ui.github.io/cloak-link/](https://zheniaterehanew-ui.github.io/cloak-link/)
- **HD Demo Video (Direct MP4):** [https://zheniaterehanew-ui.github.io/cloak-link/CloakLink_Demo.mp4](https://zheniaterehanew-ui.github.io/cloak-link/CloakLink_Demo.mp4)
- **Verified SDK Cryptographic Proof:** [`docs/sdk-proof.json`](./docs/sdk-proof.json)

---

## Studio Preview

### 1. Shareable Private Pay Links (Zero Public `0x` Exposure)
![CloakLink Private Pay Links](demo/cloaklink_paylink.png)

### 2. 135-Byte AnomaPay `PayAddress` Inspector (CRC32 + 4 Decoded Public Keys)
![CloakLink PayAddress Inspector](demo/cloaklink_inspector.png)

### 3. Shielded Multi-Recipient BNB Payroll & Official SDK AES-GCM Backup
![CloakLink Shielded Payroll](demo/cloaklink_payroll.png)

---

## How CloakLink Uses `@anomaorg/anoma-app-sdk@2.0.1`

1. **Real AnomaPay Keyring & 135-Byte `PayAddress` Cryptography:** Uses `createUserKeyring()`, `getPayAddressFromKeyring()`, `isValidPayAddress()`, and `decodePayAddress()` from `@anomaorg/anoma-app-sdk` to verify all 4 cryptographic components (`33B Authority + 33B Discovery + 33B Encryption + 32B Nullifier Key Commitment + 4B CRC32`) and block single-character address typos before funds are sent.
2. **1-Click Shareable Private Pay Links (`#pay=...`):** Freelancers, merchants, and DAOs on BNB Chain share clean payment links (`USDT`, `USDC`, `WBNB`, `FDUSD`) containing a CRC32-verified AnomaPay `PayAddress` instead of leaking a public `0x...` wallet history.
3. **Shielded Multi-Recipient Payroll + AES-GCM Encrypted Receipts:** Allocates exact `BigInt` atomic token units (`sum === total`, 0 dust drift) across CRC32-verified AnomaPay receivers and encrypts the payroll manifest with `@anomaorg/anoma-app-sdk`'s `aesEncrypt` / `aesDecrypt` using the treasury keyring's `storageKey`.
4. **Interactive Privacy Coach:** Side-by-side comparison of public BscScan `0x` leaks vs. AnomaPay's **Mint (Permit2) → Shielded Transfer → Burn** lifecycle.

---

## Quick Start

```bash
npm install
npm run typecheck
npm run build
npm test      # 6/6 real @anomaorg/anoma-app-sdk cryptographic tests passing
npm run demo  # Generates fresh 135B PayAddresses, Pay Links, payroll & AES-GCM proof
```

## License

MIT — see [LICENSE](./LICENSE).
