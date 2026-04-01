import crypto from "node:crypto";
import express, { type Request, type Response } from "express";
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
  proposals: Map<number, unknown>;
  data: Record<string, string>;
};

const vaultsById = new Map<string, Vault>();
const vaultIdByAddress = new Map<string, string>();
let nextVaultId = 1;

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
  const vault = vaultsById.get(req.params.vaultId);
  if (!vault) return res.status(404).json({ error: "Vault not found" });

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

app.get("/health", (_req, res) => res.status(200).json({ ok: true }));

app.listen(3000, () => {
  // eslint-disable-next-line no-console
  console.log("Multi-sig vault server listening on port 3000");
});
