import crypto from "node:crypto";
import express, { type Request, type Response } from "express";
import bs58 from "bs58";
import nacl from "tweetnacl";
import { PublicKey } from "@solana/web3.js";

const PROGRAM_ID = new PublicKey("11111111111111111111111111111111");

const app = express();
app.use(express.json());

type Vault = {
  id: string;
  label: string;
  address: string;
  threshold: number;
  bump: number;
  signers: string[];
  createdAt: string;
  proposals: Map<number, Proposal>;
  data: Record<string, string>;
};

type ProposalStatus = "pending" | "executed" | "cancelled";
type ProposalAction = "transfer" | "set_data" | "memo";

type Proposal = {
  id: number;
  vaultId: string;
  proposer: string;
  action: ProposalAction;
  params: Record<string, unknown>;
  status: ProposalStatus;
  signatures: Array<{ signer: string; createdAt: string }>;
  createdAt: string;
  executedAt?: string;
};

const vaultsById = new Map<string, Vault>();
const vaultIdByAddress = new Map<string, string>();
let nextVaultId = 1;
let nextProposalId = 1;

function nowIso(): string {
  return new Date().toISOString();
}

function asNonEmptyString(input: unknown): string | null {
  if (typeof input !== "string") return null;
  const trimmed = input.trim();
  return trimmed.length > 0 ? trimmed : null;
}

function normalizePubkey(input: unknown): string | null {
  if (typeof input !== "string") return null;
  try {
    return new PublicKey(input).toBase58();
  } catch {
    return null;
  }
}

function deriveVaultPda(sortedSignerAddresses: string[]): { address: string; bump: number } {
  const sha256Hash = crypto
    .createHash("sha256")
    .update(sortedSignerAddresses.join(":"))
    .digest();

  const [pda, bump] = PublicKey.findProgramAddressSync(
    [Buffer.from("vault"), sha256Hash],
    PROGRAM_ID,
  );

  return { address: pda.toBase58(), bump };
}

function getVault(req: Request, res: Response): Vault | null {
  const vault = vaultsById.get(req.params.vaultId);
  if (!vault) {
    res.status(404).json({ error: "Vault not found" });
    return null;
  }
  return vault;
}

function proposalToResponse(proposal: Proposal) {
  const { executedAt, ...rest } = proposal;
  return executedAt ? { ...rest, executedAt } : rest;
}

function validateActionAndParams(
  actionRaw: unknown,
  paramsRaw: unknown,
): { ok: true; action: ProposalAction; params: Record<string, unknown> } | { ok: false } {
  if (typeof actionRaw !== "string") return { ok: false };
  if (typeof paramsRaw !== "object" || paramsRaw === null || Array.isArray(paramsRaw)) return { ok: false };

  const action = actionRaw as ProposalAction;
  const params = paramsRaw as Record<string, unknown>;

  if (action === "transfer") {
    const to = normalizePubkey(params.to);
    const amount = params.amount;
    if (!to) return { ok: false };
    if (typeof amount !== "number" || !Number.isFinite(amount) || amount <= 0) return { ok: false };
    return { ok: true, action, params: { to, amount } };
  }

  if (action === "set_data") {
    const key = asNonEmptyString(params.key);
    const value = asNonEmptyString(params.value);
    if (!key || !value) return { ok: false };
    return { ok: true, action, params: { key, value } };
  }

  if (action === "memo") {
    const content = asNonEmptyString(params.content);
    if (!content) return { ok: false };
    return { ok: true, action, params: { content } };
  }

  return { ok: false };
}

function verifyEd25519Signature(args: {
  signer: string;
  signature: string;
  message: string;
}): boolean {
  try {
    const signerKey = new PublicKey(args.signer);
    const signatureBytes = bs58.decode(args.signature);
    if (signatureBytes.length !== nacl.sign.signatureLength) return false;
    const messageBytes = new TextEncoder().encode(args.message);
    return nacl.sign.detached.verify(messageBytes, signatureBytes, signerKey.toBytes());
  } catch {
    return false;
  }
}

app.post("/api/vault/create", (req: Request, res: Response) => {
  const label = asNonEmptyString(req.body?.label);
  const signersInput = req.body?.signers;
  const threshold = req.body?.threshold;

  if (!label) return res.status(400).json({ error: "Invalid inputs" });
  if (!Array.isArray(signersInput)) return res.status(400).json({ error: "Invalid inputs" });
  if (typeof threshold !== "number" || !Number.isInteger(threshold)) {
    return res.status(400).json({ error: "Invalid inputs" });
  }

  const normalizedSigners: string[] = [];
  for (const s of signersInput) {
    const pk = normalizePubkey(s);
    if (!pk) return res.status(400).json({ error: "Invalid inputs" });
    normalizedSigners.push(pk);
  }

  const unique = new Set(normalizedSigners);
  if (unique.size !== normalizedSigners.length) return res.status(400).json({ error: "Invalid inputs" });
  if (normalizedSigners.length < 2) return res.status(400).json({ error: "Invalid inputs" });
  if (threshold < 1 || threshold > normalizedSigners.length) return res.status(400).json({ error: "Invalid inputs" });

  const sortedSigners = [...normalizedSigners].sort();
  const { address, bump } = deriveVaultPda(sortedSigners);
  if (vaultIdByAddress.has(address)) return res.status(409).json({ error: "Vault already exists" });

  const id = String(nextVaultId++);
  const vault: Vault = {
    id,
    label,
    address,
    threshold,
    bump,
    signers: sortedSigners,
    createdAt: nowIso(),
    proposals: new Map(),
    data: {},
  };

  vaultsById.set(id, vault);
  vaultIdByAddress.set(address, id);

  return res.status(201).json({
    id: vault.id,
    label: vault.label,
    address: vault.address,
    threshold: vault.threshold,
    bump: vault.bump,
    signers: vault.signers,
    createdAt: vault.createdAt,
  });
});

app.get("/api/vault/:vaultId", (req: Request, res: Response) => {
  const vault = getVault(req, res);
  if (!vault) return;

  return res.status(200).json({
    id: vault.id,
    label: vault.label,
    address: vault.address,
    threshold: vault.threshold,
    bump: vault.bump,
    signers: vault.signers,
    proposalCount: vault.proposals.size,
    createdAt: vault.createdAt,
  });
});

app.post("/api/vault/:vaultId/propose", (req: Request, res: Response) => {
  const vault = getVault(req, res);
  if (!vault) return;

  const proposer = normalizePubkey(req.body?.proposer);
  if (!proposer) return res.status(400).json({ error: "Invalid inputs" });
  if (!vault.signers.includes(proposer)) return res.status(403).json({ error: "Not a vault signer" });

  const validated = validateActionAndParams(req.body?.action, req.body?.params);
  if (!validated.ok) return res.status(400).json({ error: "Invalid action or params" });

  const proposal: Proposal = {
    id: nextProposalId++,
    vaultId: vault.id,
    proposer,
    action: validated.action,
    params: validated.params,
    status: "pending",
    signatures: [],
    createdAt: nowIso(),
  };

  vault.proposals.set(proposal.id, proposal);
  return res.status(201).json(proposalToResponse(proposal));
});

app.get("/api/vault/:vaultId/proposals", (req: Request, res: Response) => {
  const vault = getVault(req, res);
  if (!vault) return;

  const statusFilter = req.query.status;
  if (statusFilter !== undefined) {
    if (statusFilter !== "pending" && statusFilter !== "executed" && statusFilter !== "cancelled") {
      return res.status(400).json({ error: "Invalid status filter" });
    }
  }

  const proposals = [...vault.proposals.values()]
    .filter((p) => (statusFilter ? p.status === statusFilter : true))
    .sort((a, b) => a.id - b.id);

  return res.status(200).json(proposals.map(proposalToResponse));
});

app.get("/api/vault/:vaultId/proposals/:proposalId", (req: Request, res: Response) => {
  const vault = getVault(req, res);
  if (!vault) return;

  const proposalId = Number(req.params.proposalId);
  if (!Number.isInteger(proposalId)) return res.status(404).json({ error: "Not found" });

  const proposal = vault.proposals.get(proposalId);
  if (!proposal) return res.status(404).json({ error: "Not found" });

  return res.status(200).json(proposalToResponse(proposal));
});

app.post("/api/vault/:vaultId/proposals/:proposalId/approve", (req: Request, res: Response) => {
  const vault = vaultsById.get(req.params.vaultId);
  const proposalId = Number(req.params.proposalId);
  if (!vault || !Number.isInteger(proposalId)) {
    return res.status(404).json({ error: "Vault or proposal not found" });
  }

  const proposal = vault.proposals.get(proposalId);
  if (!proposal) return res.status(404).json({ error: "Vault or proposal not found" });

  if (proposal.status === "executed") return res.status(409).json({ error: "Proposal already executed" });
  if (proposal.status === "cancelled") return res.status(409).json({ error: "Proposal already cancelled" });

  const signer = normalizePubkey(req.body?.signer);
  const signature = asNonEmptyString(req.body?.signature);
  if (!signer || !signature) return res.status(400).json({ error: "Invalid signature" });
  if (!vault.signers.includes(signer)) return res.status(403).json({ error: "Not a vault signer" });

  if (proposal.signatures.some((s) => s.signer === signer)) {
    return res.status(409).json({ error: "Already signed" });
  }

  const ok = verifyEd25519Signature({
    signer,
    signature,
    message: `approve:${proposal.id}`,
  });
  if (!ok) return res.status(400).json({ error: "Invalid signature" });

  proposal.signatures.push({ signer, createdAt: nowIso() });

  if (proposal.signatures.length >= vault.threshold) {
    proposal.status = "executed";
    proposal.executedAt = nowIso();

    if (proposal.action === "set_data") {
      const key = proposal.params.key;
      const value = proposal.params.value;
      if (typeof key === "string" && typeof value === "string") {
        vault.data[key] = value;
      }
    }
  }

  return res.status(200).json(proposalToResponse(proposal));
});

app.post("/api/vault/:vaultId/proposals/:proposalId/cancel", (req: Request, res: Response) => {
  const vault = getVault(req, res);
  if (!vault) return;

  const proposalId = Number(req.params.proposalId);
  if (!Number.isInteger(proposalId)) return res.status(404).json({ error: "Not found" });

  const proposal = vault.proposals.get(proposalId);
  if (!proposal) return res.status(404).json({ error: "Not found" });

  if (proposal.status === "executed") return res.status(409).json({ error: "Proposal already executed" });
  if (proposal.status === "cancelled") return res.status(409).json({ error: "Proposal already cancelled" });

  const signer = normalizePubkey(req.body?.signer);
  const signature = asNonEmptyString(req.body?.signature);
  if (!signer || !signature) return res.status(400).json({ error: "Invalid signature" });

  if (signer !== proposal.proposer) {
    return res.status(403).json({ error: "Only the proposer can cancel" });
  }

  const ok = verifyEd25519Signature({
    signer,
    signature,
    message: `cancel:${proposal.id}`,
  });
  if (!ok) return res.status(400).json({ error: "Invalid signature" });

  proposal.status = "cancelled";
  return res.status(200).json(proposalToResponse(proposal));
});

app.get("/api/vault/:vaultId/data", (req: Request, res: Response) => {
  const vault = getVault(req, res);
  if (!vault) return;
  return res.status(200).json({ data: vault.data });
});

app.get("/health", (_req, res) => res.status(200).json({ ok: true }));

app.listen(3000, () => {
  // eslint-disable-next-line no-console
  console.log("Multi-sig vault server listening on port 3000");
});
