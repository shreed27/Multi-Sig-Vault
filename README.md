# Multi-Sig Vault (In-Memory)

REST API for a multi-signature vault system with M-of-N threshold signing, PDA-derived vault addresses, and ed25519 signature verification for proposal approval/cancellation.

## Run

```bash
npm install
npm start
```

Server listens on port `3000`.

## API

- `POST /api/vault/create`
- `GET /api/vault/:vaultId`
- `POST /api/vault/:vaultId/propose`
- `POST /api/vault/:vaultId/proposals/:proposalId/approve`
- `POST /api/vault/:vaultId/proposals/:proposalId/cancel`
- `GET /api/vault/:vaultId/proposals`
- `GET /api/vault/:vaultId/proposals/:proposalId`
- `GET /api/vault/:vaultId/data`

## Signatures

- Approve message: `approve:<proposalId>`
- Cancel message: `cancel:<proposalId>`

Signatures are base58-encoded ed25519 detached signatures verified with `tweetnacl`.

