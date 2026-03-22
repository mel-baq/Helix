# Helix

Helix is a genetic data ownership protocol built on the Stacks blockchain. Patients register encrypted references to their DNA test results, manage which verified researchers may access specific data categories, and receive STX compensation whenever access is granted. All consent actions are logged immutably on-chain while raw genetic data remains encrypted and stored off-chain.

---

## Table of Contents

- [Overview](#overview)
- [Features](#features)
- [Data Categories](#data-categories)
- [Architecture](#architecture)
- [Contract Functions](#contract-functions)
  - [Patient Functions](#patient-functions)
  - [Researcher Functions](#researcher-functions)
  - [Read-Only Functions](#read-only-functions)
  - [Admin Functions](#admin-functions)
- [Error Codes](#error-codes)
- [Prerequisites](#prerequisites)
- [Installation](#installation)
- [Running Tests](#running-tests)
- [Deployment](#deployment)
- [Protocol Economics](#protocol-economics)
- [Security Considerations](#security-considerations)
- [License](#license)

---

## Overview

Helix solves the problem of institutional control over personal genetic data. Today, genomics companies retain ownership of DNA results long after a test is performed, and patients have little visibility or recourse when that data is shared with third parties. Helix inverts this model:

- Patients register a SHA-256 hash and IPFS/content-addressed URI pointing to their encrypted genetic data.
- Researchers submit on-chain access requests specifying the data categories they need, the duration, and an STX payment offer.
- Patients approve or reject requests at their own discretion. Approval triggers an atomic STX transfer and records a time-bounded consent.
- Patients can revoke consent at any time, immediately invalidating researcher access.
- A 10% platform fee on each transaction funds the protocol treasury.

No raw genetic data ever touches the chain. Only encrypted references, hashes, and consent metadata are stored on-chain.

---

## Features

- **Patient-controlled records** — Patients register encrypted off-chain data references and retain sole authority over who accesses them.
- **Granular consent** — Consent is scoped to specific data categories (ancestry, health risk, carrier status, pharmacogenomics, traits, raw sequence) using a six-bit bitmask. Researchers can only request categories present in the target record.
- **Time-bounded access** — Every consent has a configurable expiry (minimum 1 day, maximum 1 year in Stacks blocks). Access automatically lapses when the consent window closes.
- **Instant revocation** — Patients revoke any consent at any time. The fast-lookup index is deleted immediately, so `check-access` returns false on the next call.
- **Access request workflow** — Researchers submit formal requests with a stated purpose, category scope, payment offer, and duration. Patients approve, reject, or allow researchers to cancel while requests remain pending.
- **Researcher verification** — Only researchers verified by the contract owner can submit access requests, providing a layer of institutional accountability.
- **STX compensation** — Payment is transferred atomically during consent approval. Patients receive 90% of the agreed amount; 10% accrues in the protocol treasury.
- **Immutable audit log** — Every significant action (registration, record addition, consent grant, revocation, etc.) is appended to an on-chain audit map indexed by a monotonically increasing entry ID.
- **Emergency pause** — The contract owner can pause all patient and researcher actions without affecting existing read queries.
- **Treasury management** — The contract owner can withdraw accumulated platform fees to any recipient principal.

---

## Data Categories

Categories are represented as a bitmask. A record or consent can include any combination of the six flags.

| Constant | Value | Description |
|---|---|---|
| `CATEGORY-ANCESTRY` | `1` | Ancestry and ethnicity composition |
| `CATEGORY-HEALTH-RISK` | `2` | Polygenic disease risk scores |
| `CATEGORY-CARRIER-STATUS` | `4` | Recessive condition carrier variants |
| `CATEGORY-PHARMACOGENOMICS` | `8` | Drug metabolism and response markers |
| `CATEGORY-TRAITS` | `16` | Non-medical phenotypic traits |
| `CATEGORY-RAW-SEQUENCE` | `32` | Full or partial raw sequence data (most sensitive) |
| `CATEGORY-ALL` | `63` | All six categories combined |

To combine categories, sum their values. For example, ancestry and health risk together = `3`.

---

## Architecture

```
Patient                 Helix Contract               Researcher
  |                          |                            |
  |-- register-patient() --> |                            |
  |-- add-genetic-record()-> |                            |
  |                          | <-- register-researcher() -|
  |                          | <-- (owner verifies) ------|
  |                          | <-- request-access() ------|
  |-- approve-access-req()-> |                            |
  |   (STX transferred)      |--- consent recorded -----> |
  |                          |                            |
  |                          | <-- check-access() --------|
  |-- revoke-consent() ----> |                            |
  |                          |--- access invalidated ----> |
```

Off-chain components:
- Encrypted genetic data bundle stored on IPFS or equivalent content-addressable storage.
- Patient holds the private decryption key. The `encryption-key-hint` field on-chain records a public key identifier so researchers know which key material to request via a separate secure channel.
- SHA-256 hash of the encrypted bundle is stored on-chain for integrity verification.

---

## Contract Functions

### Patient Functions

#### `register-patient`

Registers the transaction sender as a patient.

| Parameter | Type | Description |
|---|---|---|
| — | — | No parameters |

Returns `(ok true)` on success. Fails if the sender is already registered or the contract is paused.

---

#### `add-genetic-record`

Registers a reference to an encrypted off-chain genetic data bundle.

| Parameter | Type | Description |
|---|---|---|
| `data-hash` | `(buff 32)` | SHA-256 hash of the encrypted data bundle (must be exactly 32 bytes) |
| `storage-uri` | `(string-ascii 128)` | IPFS CID or content-addressed URI pointing to the encrypted bundle |
| `categories` | `uint` | Bitmask of data categories contained in this record |
| `encryption-key-hint` | `(string-ascii 64)` | Public key identifier used to encrypt the data |

Returns `(ok record-id)` where `record-id` is the newly assigned numeric identifier. Fails if the patient is not registered, the contract is paused, `categories` is invalid, or `data-hash` is not 32 bytes. Each patient may hold up to 20 records.

---

#### `update-genetic-record`

Updates the storage reference for an existing record, for example after re-encryption or storage migration. Does not change the data categories.

| Parameter | Type | Description |
|---|---|---|
| `record-id` | `uint` | ID of the record to update |
| `new-data-hash` | `(buff 32)` | Replacement SHA-256 hash |
| `new-storage-uri` | `(string-ascii 128)` | Replacement storage URI |
| `new-key-hint` | `(string-ascii 64)` | Replacement encryption key hint |

Returns `(ok true)`. Only the patient who created the record may call this function.

---

#### `deactivate-record`

Marks a record as inactive, preventing new consents from referencing it. Existing active consents are not affected.

| Parameter | Type | Description |
|---|---|---|
| `record-id` | `uint` | ID of the record to deactivate |

Returns `(ok true)`. Only the owning patient may call this function.

---

#### `approve-access-request`

Approves a pending researcher access request, minting a consent record and transferring STX.

| Parameter | Type | Description |
|---|---|---|
| `request-id` | `uint` | ID of the access request to approve |
| `study-ref` | `(string-ascii 128)` | Optional IRB approval number or study protocol hash for the audit trail |

Returns `(ok consent-id)`. The function atomically:
1. Transfers `offered-payment - platform-fee` STX from the researcher to the patient.
2. Transfers the platform fee to the contract treasury.
3. Records the consent with an expiry block calculated as `current-block + requested-duration`.

Only the patient named in the request may call this function. The request must still be in `"pending"` status and the record must be active.

---

#### `reject-access-request`

Rejects a pending access request without transferring any funds.

| Parameter | Type | Description |
|---|---|---|
| `request-id` | `uint` | ID of the request to reject |

Returns `(ok true)`. Only the patient named in the request may call this function.

---

#### `revoke-consent`

Revokes an active consent immediately, regardless of whether the consent window has expired.

| Parameter | Type | Description |
|---|---|---|
| `consent-id` | `uint` | ID of the consent to revoke |

Returns `(ok true)`. Deletes the fast-lookup index entry so subsequent calls to `check-access` return false without reading the consent record. No STX is returned to the researcher upon revocation. Only the patient who granted the consent may call this function.

---

### Researcher Functions

#### `register-researcher`

Registers the transaction sender as a researcher or institution. Newly registered researchers are unverified by default and cannot submit access requests until the contract owner calls `verify-researcher`.

| Parameter | Type | Description |
|---|---|---|
| `name` | `(string-ascii 64)` | Researcher or principal investigator name |
| `institution` | `(string-ascii 128)` | Affiliated institution or organization |

Returns `(ok true)`. Fails if the sender is already registered or the contract is paused.

---

#### `request-access`

Submits an access request to a patient for a specific genetic record.

| Parameter | Type | Description |
|---|---|---|
| `patient` | `principal` | Stacks address of the patient whose record is targeted |
| `record-id` | `uint` | ID of the genetic record requested |
| `requested-categories` | `uint` | Bitmask of the categories the researcher needs (must be a subset of the record's categories) |
| `offered-payment` | `uint` | STX offered in micro-STX (`0` is valid for pro-bono research) |
| `duration-blocks` | `uint` | Requested consent duration in Stacks blocks (144–52560) |
| `purpose` | `(string-ascii 256)` | Plain-language description of the research purpose |

Returns `(ok request-id)`. The caller must be a verified, active researcher. The requested categories must be a bitwise subset of those present in the target record. Duration must be between `MIN-CONSENT-DURATION` (144 blocks, ~1 day) and `MAX-CONSENT-DURATION` (52560 blocks, ~1 year).

---

#### `cancel-access-request`

Cancels a pending access request before the patient has acted on it.

| Parameter | Type | Description |
|---|---|---|
| `request-id` | `uint` | ID of the request to cancel |

Returns `(ok true)`. Only the researcher who submitted the request may cancel it. The request must still be in `"pending"` status.

---

### Read-Only Functions

#### `check-access`

Returns a detailed access status for a researcher/record pair.

| Parameter | Type | Description |
|---|---|---|
| `researcher` | `principal` | Researcher address to check |
| `record-id` | `uint` | Record ID to check against |

Returns:
```
(ok {
  has-access:         bool,
  consent-id:         uint,
  granted-categories: uint,
  expires-at:         uint,
  blocks-remaining:   uint
})
```

`has-access` is `true` only when a non-revoked consent exists and `expires-at > stacks-block-height`.

---

#### `check-category-access`

Returns a boolean indicating whether a researcher has active, non-revoked consent for a specific data category.

| Parameter | Type | Description |
|---|---|---|
| `researcher` | `principal` | Researcher address |
| `record-id` | `uint` | Record ID |
| `category` | `uint` | Single-bit category flag to check |

Returns `(ok bool)`.

---

#### `get-patient`

Returns the patient profile for the given principal, or `none` if not registered.

| Parameter | Type |
|---|---|
| `patient` | `principal` |

---

#### `get-genetic-record`

Returns the full genetic record map entry for a given record ID, or `none`.

| Parameter | Type |
|---|---|
| `record-id` | `uint` |

---

#### `get-patient-record-at`

Returns the record ID stored at a given index in the patient's record list.

| Parameter | Type |
|---|---|
| `patient` | `principal` |
| `index` | `uint` |

---

#### `get-patient-record-count`

Returns the number of records registered by a patient.

| Parameter | Type |
|---|---|
| `patient` | `principal` |

---

#### `get-researcher`

Returns the researcher profile for the given principal, or `none`.

| Parameter | Type |
|---|---|
| `researcher` | `principal` |

---

#### `get-consent`

Returns the full consent record for a given consent ID, or `none`.

| Parameter | Type |
|---|---|
| `consent-id` | `uint` |

---

#### `get-access-request`

Returns the full access request for a given request ID, or `none`.

| Parameter | Type |
|---|---|
| `request-id` | `uint` |

---

#### `get-audit-entry`

Returns a single audit log entry by its entry ID.

| Parameter | Type |
|---|---|
| `entry-id` | `uint` |

---

#### `get-protocol-stats`

Returns aggregate protocol statistics with no parameters.

```
{
  total-patients:        uint,
  total-researchers:     uint,
  total-consents-issued: uint,
  total-access-payments: uint,
  treasury-balance:      uint,
  is-paused:             bool,
  current-block:         uint
}
```

---

### Admin Functions

These functions are restricted to the `CONTRACT-OWNER` principal set at deployment.

#### `verify-researcher`

Grants a registered researcher the ability to submit access requests.

| Parameter | Type | Description |
|---|---|---|
| `researcher` | `principal` | Address of the researcher to verify |

Returns `(ok true)`.

---

#### `revoke-researcher`

Removes verification from a researcher and deactivates their account. Existing consents are unaffected but no new requests can be submitted.

| Parameter | Type | Description |
|---|---|---|
| `researcher` | `principal` | Address of the researcher to revoke |

Returns `(ok true)`.

---

#### `set-paused`

Pauses or unpauses all patient-facing and researcher-facing write functions. Read-only functions continue to operate normally.

| Parameter | Type | Description |
|---|---|---|
| `paused` | `bool` | `true` to pause, `false` to resume |

Returns `(ok true)`.

---

#### `withdraw-treasury`

Transfers STX from the contract treasury to a specified recipient.

| Parameter | Type | Description |
|---|---|---|
| `amount` | `uint` | Amount in micro-STX to withdraw |
| `recipient` | `principal` | Address to receive the funds |

Returns `(ok true)`. Fails if `amount` exceeds the current treasury balance.

---

## Error Codes

| Code | Constant | Description |
|---|---|---|
| `u100` | `ERR-NOT-AUTHORIZED` | Caller is not permitted to perform this action |
| `u101` | `ERR-ALREADY-REGISTERED` | Principal is already registered as a patient or researcher |
| `u102` | `ERR-NOT-REGISTERED` | Caller is not a registered patient |
| `u103` | `ERR-RECORD-NOT-FOUND` | No genetic record exists for the given ID |
| `u104` | `ERR-CONSENT-NOT-FOUND` | No consent record exists for the given ID |
| `u105` | `ERR-CONSENT-EXPIRED` | The consent window has passed |
| `u106` | `ERR-CONSENT-REVOKED` | The consent has already been revoked |
| `u107` | `ERR-RESEARCHER-NOT-FOUND` | No researcher profile exists for the given principal |
| `u108` | `ERR-INVALID-CATEGORY` | Category bitmask is zero, exceeds the six-bit maximum, or is not a subset of the record's categories |
| `u109` | `ERR-INVALID-DURATION` | Duration is outside the allowed range (144–52560 blocks) |
| `u110` | `ERR-INSUFFICIENT-PAYMENT` | Requested withdrawal exceeds the treasury balance |
| `u111` | `ERR-TRANSFER-FAILED` | STX transfer failed |
| `u112` | `ERR-ALREADY-CONSENTED` | Reserved for duplicate consent prevention |
| `u113` | `ERR-PAUSED` | Contract is currently paused |
| `u114` | `ERR-INVALID-HASH` | `data-hash` is not exactly 32 bytes |
| `u115` | `ERR-REQUEST-NOT-FOUND` | No access request exists for the given ID |
| `u116` | `ERR-REQUEST-ALREADY-PROCESSED` | The request has already been approved, rejected, or cancelled |

---

## Prerequisites

- [Clarinet](https://github.com/hirosystems/clarinet) v2.x or later
- [Node.js](https://nodejs.org/) v18 or later (for off-chain tooling and test helpers)
- [Stacks CLI](https://docs.hiro.so/stacks-cli) (optional, for manual transaction broadcasting)
- A Stacks wallet (e.g., [Leather](https://leather.io/)) for testnet and mainnet deployment

---

## Installation

### 1. Install Clarinet

On macOS with Homebrew:

```bash
brew install clarinet
```

On Linux or Windows (via installer script):

```bash
curl -sSL https://github.com/hirosystems/clarinet/releases/latest/download/clarinet-linux-x64.tar.gz \
  | tar -xz -C /usr/local/bin
```

Verify the installation:

```bash
clarinet --version
```

### 2. Clone the Repository

```bash
git clone https://github.com/your-org/helix.git
cd helix
```

### 3. Initialize the Clarinet Project

If the `Clarinet.toml` and `contracts/` directory are already present, no additional initialization is required. Otherwise:

```bash
clarinet new helix
cd helix
```

Place `helix.clar` inside the `contracts/` directory and register it in `Clarinet.toml`:

```toml
[contracts.helix]
path = "contracts/helix.clar"
```

### 4. Check the Contract

```bash
clarinet check
```

All checks should pass with no warnings or errors.

---

## Running Tests

Clarinet supports both REPL-based exploration and automated test suites written in TypeScript using Vitest.

### Interactive REPL

```bash
clarinet console
```

Example session:

```clarinet
;; Register a patient
(contract-call? .helix register-patient)

;; Add a genetic record (ancestry + health-risk categories = bitmask 3)
(contract-call? .helix add-genetic-record
  0x0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20
  "ipfs://QmExampleCID"
  u3
  "pubkey-hint-abc123")

;; Check protocol stats
(contract-call? .helix get-protocol-stats)
```

### Automated Tests

```bash
clarinet test
```

Test files live in the `tests/` directory. Add new test files following the pattern `tests/helix_test.ts`.

---

## Deployment

### Testnet Deployment

1. Configure your deployer wallet in `~/.stacks-cli/config.json` or use environment variables.

2. Deploy to Stacks testnet using Clarinet:

```bash
clarinet deployments generate --testnet
clarinet deployments apply --testnet
```

3. Alternatively, deploy using the Stacks CLI directly:

```bash
stacks deploy \
  --contract-name helix \
  --source contracts/helix.clar \
  --network testnet \
  --fee 10000 \
  --nonce <your-nonce>
```

4. After deployment, note the contract address (e.g., `ST1XXXX...YYYY.helix`). This address is the `CONTRACT-OWNER` and is the only principal authorized to call admin functions.

### Mainnet Deployment

1. Audit the contract thoroughly before mainnet deployment. At minimum:
   - Review all STX transfer paths.
   - Confirm the `CONTRACT-OWNER` address is a multi-sig or hardware-wallet-controlled principal.
   - Verify the platform fee constant (`PLATFORM-FEE-BPS = 1000`) is intentional.

2. Generate and review the mainnet deployment plan:

```bash
clarinet deployments generate --mainnet
```

3. Apply after final review:

```bash
clarinet deployments apply --mainnet
```

4. Verify the deployment on the [Stacks Explorer](https://explorer.stacks.co/).

### Post-Deployment Checklist

- Confirm `get-protocol-stats` returns expected initial values.
- Confirm `contract-paused` is `false`.
- Call `verify-researcher` for any institutions that should be active from launch.
- Document the deployed contract address in all client applications and off-chain tooling.

---

## Protocol Economics

| Parameter | Value | Notes |
|---|---|---|
| Platform fee | 10% (`1000` bps) | Deducted from each access payment at consent approval |
| Patient share | 90% of `offered-payment` | Transferred directly to patient on approval |
| Treasury | Accrues platform fees | Withdrawable by `CONTRACT-OWNER` only |
| Minimum consent duration | 144 blocks (~1 day) | Prevents trivially short access grants |
| Maximum consent duration | 52560 blocks (~1 year) | Enforces periodic consent renewal |
| Pro-bono access | Supported | `offered-payment = 0` is valid; no STX transfer occurs |
| Max records per patient | 20 | Enforced by the `patient-records` index map |

Block time on Stacks is approximately 10 minutes, anchored to Bitcoin's block production. Duration estimates above assume this average.

---

## Security Considerations

**Off-chain data security.** Raw genetic data is never written to the chain. The protocol stores only a SHA-256 hash and a URI. Patients are solely responsible for the security of their encryption keys. Loss of the private key means data is irretrievable.

**Researcher verification.** The contract owner acts as a gatekeeper. In production, this role should be held by a governance mechanism (multi-sig, DAO) rather than a single EOA to prevent a single point of failure in the verification process.

**Consent revocation and payment.** STX paid at consent-approval time is not refunded on revocation. Researchers should treat payment as compensation for the consent itself, not for a guaranteed access window. Agreements around refund policies must be handled off-chain.

**Re-entrancy.** All STX transfers use `stx-transfer?` which is atomic and does not call external contracts, so standard re-entrancy patterns do not apply. `try!` is used on all transfers so any failure halts execution.

**Category bitmask validation.** The `valid-categories` and `categories-subset` helpers ensure researchers cannot request categories that were not declared in the record, and cannot request the zero-mask or overflow the six-bit range.

**Audit log integrity.** The audit log is append-only. Once written, entries cannot be modified or deleted, providing a permanent record of all consent lifecycle events.

**Pause mechanism.** The pause flag is a centralized control. In a production deployment consider placing `set-paused` behind a time-lock or multi-sig threshold to prevent unilateral disruption.

---

## License

This project is released under the MIT License. See `LICENSE` for full terms.