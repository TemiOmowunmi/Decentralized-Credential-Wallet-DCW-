# Decentralized Credential Wallet (DCW)

## Overview

**Decentralized Credential Wallet (DCW)** is a Web3 project built on the Stacks blockchain using Clarity smart contracts. It provides a privacy-preserving, user-controlled system for managing and sharing digital credentials (e.g., diplomas, certifications, employment history) in a decentralized manner. Users store credentials in a personal wallet and can issue revocable shares to third parties, such as employers or banks, without exposing full details. Shares can be revoked at any time, ensuring user sovereignty.

### Real-World Problems Solved
- **Privacy Erosion in Centralized Systems**: Traditional credential verification (e.g., via platforms like LinkedIn or government portals) often requires sharing full personal data, leading to risks of data breaches and unauthorized reuse. DCW enables zero-knowledge sharing—reveal only necessary attributes (e.g., "graduated with degree X" without full transcript).
- **Lack of User Control**: Once shared, credentials are hard to revoke in legacy systems. DCW's revocable shares allow instant revocation, addressing issues like job rejections or relationship breakdowns where access must be withdrawn.
- **Inefficient Verification**: Manual checks (e.g., emailing PDFs) are slow and fraud-prone. DCW uses on-chain verification for tamper-proof, instant audits, streamlining hiring, KYC, and compliance in sectors like finance, education, and healthcare.
- **Interoperability Gaps**: Siloed credential systems (e.g., university vs. corporate databases) hinder mobility. DCW standardizes credentials on blockchain, enabling cross-border, trustless verification.

By leveraging Stacks' Bitcoin-anchored security, DCW ensures high integrity without relying on volatile tokens—using STX for fees and sBTC for optional anchoring.

## Architecture
DCW consists of 6 core Clarity smart contracts, deployed on Stacks mainnet/testnet. Credentials are stored as encrypted off-chain data (IPFS/Ceramic) with on-chain hashes for integrity. Sharing uses time-bound, attribute-specific tokens (NFT-like shares) that can be burned for revocation.

### Key Smart Contracts
1. **CredentialIssuer.clar**  
   - **Purpose**: Allows trusted issuers (e.g., universities) to mint and sign credentials.  
   - **Key Functions**:  
     - `issue-credential` (principal, hash, attributes): Mints a credential NFT with metadata hash.  
     - `verify-issuer` (principal): Registers issuers via multisig.  
   - **Storage**: Maps issuer addresses to approval status.  
   - **Security**: Only approved issuers can mint; uses SIP-010 for fungible-ish tokens but customized for credentials.

2. **UserWallet.clar**  
   - **Purpose**: User's personal vault for receiving and managing credentials.  
   - **Key Functions**:  
     - `store-credential` (tx-sender, credential-id, encrypted-data-hash): Stores user-owned credential.  
     - `list-credentials` (tx-sender): Returns user's credential inventory.  
   - **Storage**: Maps user principals to lists of credential IDs.  
   - **Security**: Principal-based access; integrates with Stacks auth for wallet linking.

3. **ShareManager.clar**  
   - **Purpose**: Creates revocable share tokens for selective disclosure.  
   - **Key Functions**:  
     - `create-share` (tx-sender, credential-id, recipient, attributes-mask, expiry): Mints a share NFT with masked attributes (e.g., reveal only "degree type").  
     - `transfer-share` (share-id, new-recipient): Allows share delegation.  
   - **Storage**: Maps share IDs to expiry timestamps and attribute bitmasks.  
   - **Security**: Time-locked (burns on expiry); uses Clarity's `as-max-len?` for bounded lists.

4. **RevocationEngine.clar**  
   - **Purpose**: Handles revocation of shares to enforce user control.  
   - **Key Functions**:  
     - `revoke-share` (tx-sender, share-id): Burns the share token if owner.  
     - `is-revoked?` (share-id): Checks revocation status for verifiers.  
   - **Storage**: Set of revoked share IDs.  
   - **Security**: Atomic burn via Clarity's `burn` trait; emits events for off-chain indexing.

5. **Verifier.clar**  
   - **Purpose**: Enables third parties to query and validate shared credentials without full access.  
   - **Key Functions**:  
     - `verify-share` (share-id, provided-attributes): Checks hash integrity and mask match.  
     - `get-disclosed-attributes` (share-id): Returns masked data (on-chain hash + off-chain fetch).  
   - **Storage**: None (stateless queries).  
   - **Security**: Zero-knowledge via merkle proofs (integrated with off-chain lib); prevents replay attacks with nonce.

6. **AccessController.clar**  
   - **Purpose**: Manages roles and permissions across the ecosystem (e.g., admin for issuer approvals).  
   - **Key Functions**:  
     - `grant-role` (admin, principal, role): Assigns roles like ISSUER or VERIFIER.  
     - `check-role` (principal, role): Authorization guard.  
   - **Storage**: Maps roles to principal lists.  
   - **Security**: Hierarchical roles with Clarity's `define-private` for guards; upgradable via proxy if needed.

### Data Flow
1. Issuer mints credential → User stores in wallet.
2. User creates share (e.g., expiry: 30 days, mask: degree only) → Recipient gets share ID.
3. Verifier queries share → Fetches masked data from IPFS, validates hash/on-chain status.
4. User revokes → Share burns, future verifications fail.

## Tech Stack
- **Blockchain**: Stacks (Clarity v2).
- **Frontend**: React + Stacks.js (for wallet connect, tx signing).
- **Off-Chain Storage**: IPFS for encrypted credential blobs; Ceramic for DID-based user IDs.
- **Verification**: Zero-knowledge proofs via @zk-kit (JS lib, called off-chain).
- **Deployment**: Hiro's Clarinet for local testing; Stack CLI for mainnet.
- **Testing**: Clarinet suite + Mocha for unit/integration.

## Getting Started
### Prerequisites
- Node.js 18+
- Rust (for Stacks CLI)
- Clarinet (via `cargo install --git https://github.com/hirosystems/clarinet`)

### Installation
1. Clone the repo:
   ```
   git clone `git clone <repo-url>`
   cd dcw
   ```
2. Install dependencies:
   ```
   npm install
   ```
3. Run local Stacks node:
   ```
   clarinet integrate
   ```

### Development
- **Contracts**: Edit `.clar` files in `/contracts/`. Use `clarinet check` for linting.
- **Frontend**: `cd frontend && npm start` (runs on http://localhost:3000).
- **Deploy**: 
  ```
  clarinet deploy --network mainnet
  ```
  Update `config.toml` with your API key from Hiro.

### Testing
Run full suite:
```
clarinet test
npm test  # Frontend tests
```
Example test in `tests/credential-issuer_test.clar`:
```clarity
(define-public (test-issue-credential)
  (ok? (contract-call? .credential-issuer issue-credential tx-sender "hash" {degree: "BS"}))
)
```

## Deployment & Costs
- **Gas Fees**: ~0.001 STX per tx (low due to Clarity efficiency).
- **Storage**: ~0.0001 STX per credential (pays for on-chain maps).
- Deployed contracts will be verifiable on [Stacks Explorer](https://explorer.stacks.co).


## Contributing
Fork, PR with tests. Follow Clarity style guide. Issues welcome!

## License
MIT. See [LICENSE](LICENSE).
