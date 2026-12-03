import { createCipheriv, createDecipheriv, createHash, randomBytes, scryptSync } from "node:crypto";

function trimTrailingSlashes(raw: string): string {
  let end = raw.length;
  while (end > 0 && raw.charCodeAt(end - 1) === 47) end--;
  return raw.slice(0, end);
}

function deriveLocalKek(secret: string, version: string): Buffer {
  return scryptSync(secret, `agentshield-kms:${version}`, 32);
}

export interface VaultSecretValue {
  key: string;
  value: string;
  version?: number;
  leaseDuration?: number;
}

export interface EncryptedVaultSecret {
  key: string;
  ciphertext: string;
  iv: string;
  tag: string;
  version: number;
  createdAt: string;
  expiresAt?: string;
}

export interface SealedVaultBundle {
  version: string;
  encryptedPayload: string;
  iv: string;
  tag: string;
  checksum: string;
  createdAt: string;
}

export interface KmsEnvelopeConfig {
  provider: "aws-kms" | "gcp-kms" | "vault" | "local-wrap";
  keyId: string;
  keyVersion?: string;
  endpoint?: string;
  authToken?: string;
  namespace?: string;
  masterWrapSecret?: string;
}

export interface VaultEnvelopeRecord {
  v: 1;
  provider: KmsEnvelopeConfig["provider"];
  keyId: string;
  keyVersion: string;
  wrappedDek: string;
  iv: string;
  tag: string;
  ciphertext: string;
  aad?: string;
}

export interface ZeroTrustVaultProvider {
  name: string;
  fetchSecret(key: string): Promise<string | null>;
  injectIntoEnvironment(secretKeys: string[]): Promise<Record<string, string>>;
}

export interface VaultInjectorOptions {
  initialStore?: Record<string, string>;
  masterKey?: string | Buffer;
}

/**
 * Enterprise Zero-Trust Vault Injector:
 * Instead of keeping plaintext credentials in local `.env` files where autonomous AI agents can read them,
 * AgentShield fetches ephemeral tokens on-demand from enterprise secrets managers (HashiCorp Vault, AWS, Mock)
 * and only injects sanitized surrogate tokens to the agent.
 *
 * Supports AES-256-GCM authenticated encryption at rest, token rotation, and lease expiration.
 */
export class VaultInjector {
  private secretsStore = new Map<string, string>();
  private encryptedStore = new Map<string, EncryptedVaultSecret>();
  private masterKey: Buffer;

  constructor(options?: Record<string, string> | VaultInjectorOptions) {
    if (options && ("initialStore" in options || "masterKey" in options)) {
      const opts = options as VaultInjectorOptions;
      if (opts.initialStore) {
        for (const [k, v] of Object.entries(opts.initialStore)) {
          this.secretsStore.set(k, v);
        }
      }
      this.masterKey = this.normalizeKey(opts.masterKey || randomBytes(32));
    } else if (options) {
      for (const [k, v] of Object.entries(options as Record<string, string>)) {
        this.secretsStore.set(k, v);
      }
      this.masterKey = randomBytes(32);
    } else {
      this.masterKey = randomBytes(32);
    }
  }

  private normalizeKey(key: string | Buffer): Buffer {
    if (Buffer.isBuffer(key) && key.length === 32) {
      return key;
    }
    // Hash key with SHA-256 to guarantee 256 bits (32 bytes)
    return createHash("sha256").update(key).digest();
  }

  /**
   * Sets or updates a secret in the vault
   */
  public registerSecret(key: string, value: string): void {
    this.secretsStore.set(key, value);
    // Also update encrypted store
    this.storeEncryptedSecret(key, value);
  }

  /**
   * Encrypts a secret value using AES-256-GCM with authenticated tag
   */
  public encryptSecret(key: string, value: string, ttlMs?: number): EncryptedVaultSecret {
    const iv = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", this.masterKey, iv);
    let ciphertext = cipher.update(value, "utf8", "base64");
    ciphertext += cipher.final("base64");
    const tag = cipher.getAuthTag().toString("base64");

    const now = Date.now();
    const existing = this.encryptedStore.get(key);
    const version = (existing?.version || 0) + 1;

    return {
      key,
      ciphertext,
      iv: iv.toString("base64"),
      tag,
      version,
      createdAt: new Date(now).toISOString(),
      expiresAt: ttlMs ? new Date(now + ttlMs).toISOString() : undefined,
    };
  }

  /**
   * Decrypts an encrypted vault secret verifying integrity via GCM auth tag
   */
  public decryptSecret(encrypted: EncryptedVaultSecret): string | null {
    if (encrypted.expiresAt && new Date(encrypted.expiresAt).getTime() < Date.now()) {
      return null; // Expired lease
    }

    try {
      const iv = Buffer.from(encrypted.iv, "base64");
      const tag = Buffer.from(encrypted.tag, "base64");
      const decipher = createDecipheriv("aes-256-gcm", this.masterKey, iv);
      decipher.setAuthTag(tag);
      let decrypted = decipher.update(encrypted.ciphertext, "base64", "utf8");
      decrypted += decipher.final("utf8");
      return decrypted;
    } catch {
      return null; // Authentication failed or data tampered
    }
  }

  /**
   * Stores secret encrypted under AES-256-GCM in the central vault
   */
  public storeEncryptedSecret(key: string, value: string, ttlMs?: number): EncryptedVaultSecret {
    const enc = this.encryptSecret(key, value, ttlMs);
    this.encryptedStore.set(key, enc);
    this.secretsStore.set(key, value);
    return enc;
  }

  /**
   * Retrieves and decrypts secret by key, verifying lease expiration
   */
  public getDecryptedSecret(key: string): string | null {
    const enc = this.encryptedStore.get(key);
    if (!enc) {
      return this.secretsStore.get(key) || null;
    }
    return this.decryptSecret(enc);
  }

  /**
   * Rotates master vault encryption key and re-encrypts all stored secrets
   */
  public rotateMasterKey(newMasterKey: string | Buffer): void {
    const newKeyBuffer = this.normalizeKey(newMasterKey);
    const decryptedEntries: Array<{ key: string; value: string; ttlMs?: number }> = [];

    for (const [key, enc] of this.encryptedStore.entries()) {
      const val = this.decryptSecret(enc);
      if (val !== null) {
        let ttlMs: number | undefined;
        if (enc.expiresAt) {
          const remaining = new Date(enc.expiresAt).getTime() - Date.now();
          if (remaining > 0) ttlMs = remaining;
        }
        decryptedEntries.push({ key, value: val, ttlMs });
      }
    }

    this.masterKey = newKeyBuffer;
    this.encryptedStore.clear();

    for (const entry of decryptedEntries) {
      this.storeEncryptedSecret(entry.key, entry.value, entry.ttlMs);
    }
  }

  /**
   * Exports an encrypted, tamper-evident bundle of all current vault secrets
   */
  public sealVaultBundle(): SealedVaultBundle {
    const entries = Array.from(this.encryptedStore.values());
    const jsonStr = JSON.stringify(entries);
    const iv = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", this.masterKey, iv);
    let encryptedPayload = cipher.update(jsonStr, "utf8", "base64");
    encryptedPayload += cipher.final("base64");
    const tag = cipher.getAuthTag().toString("base64");
    const checksum = createHash("sha256").update(encryptedPayload).digest("hex");

    return {
      version: "1.0.0",
      encryptedPayload,
      iv: iv.toString("base64"),
      tag,
      checksum,
      createdAt: new Date().toISOString(),
    };
  }

  /**
   * Unseals and loads an encrypted vault bundle
   */
  public unsealVaultBundle(bundle: SealedVaultBundle): number {
    const expectedChecksum = createHash("sha256").update(bundle.encryptedPayload).digest("hex");
    if (bundle.checksum !== expectedChecksum) {
      throw new Error("Vault bundle integrity verification failed: checksum mismatch");
    }

    const iv = Buffer.from(bundle.iv, "base64");
    const tag = Buffer.from(bundle.tag, "base64");
    const decipher = createDecipheriv("aes-256-gcm", this.masterKey, iv);
    decipher.setAuthTag(tag);
    let decrypted = decipher.update(bundle.encryptedPayload, "base64", "utf8");
    decrypted += decipher.final("utf8");

    const entries = JSON.parse(decrypted) as EncryptedVaultSecret[];
    let loaded = 0;
    for (const entry of entries) {
      const plain = this.decryptSecret(entry);
      if (plain !== null) {
        this.encryptedStore.set(entry.key, entry);
        this.secretsStore.set(entry.key, plain);
        loaded++;
      }
    }
    return loaded;
  }

  /**
   * Revokes a secret from the vault immediately
   */
  public revokeSecret(key: string): boolean {
    const removedPlain = this.secretsStore.delete(key);
    const removedEnc = this.encryptedStore.delete(key);
    return removedPlain || removedEnc;
  }

  /**
   * Generates a zero-trust safe surrogate reference for an AI agent:
   * e.g. "OPENAI_API_KEY" -> "VAULT_REF:sec_9f81a7"
   * The real token is never handed to the agent shell.
   */
  public generateSurrogate(key: string): string {
    const hash = Buffer.from(key).toString("base64url").substring(0, 8);
    return `[VAULT_INJECTED:${key}:${hash}]`;
  }

  /**
   * Injects vault secrets safely into runtime execution environment
   */
  public injectSafeEnvironment(keys: string[]): {
    safeEnv: Record<string, string>;
    mapping: Map<string, string>;
  } {
    const safeEnv: Record<string, string> = {};
    const mapping = new Map<string, string>();

    for (const key of keys) {
      const realSecret = this.getDecryptedSecret(key) || process.env[key];
      if (realSecret) {
        const surrogate = this.generateSurrogate(key);
        safeEnv[key] = surrogate;
        mapping.set(surrogate, realSecret);
      }
    }

    return { safeEnv, mapping };
  }

  /**
   * Resolves a surrogate token back to real credential at proxy/outbound network call boundary
   */
  public resolveSurrogate(surrogate: string, mapping: Map<string, string>): string | null {
    return mapping.get(surrogate) || null;
  }

  /**
   * Static helper: Encrypts any arbitrary payload using AES-256-GCM
   */
  public static encryptPayload(
    data: unknown,
    key: string | Buffer,
  ): { ciphertext: string; iv: string; tag: string } {
    const keyBuf =
      Buffer.isBuffer(key) && key.length === 32 ? key : createHash("sha256").update(key).digest();
    const iv = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", keyBuf, iv);
    const json = JSON.stringify(data);
    let ciphertext = cipher.update(json, "utf8", "base64");
    ciphertext += cipher.final("base64");
    const tag = cipher.getAuthTag().toString("base64");
    return { ciphertext, iv: iv.toString("base64"), tag };
  }

  /**
   * Static helper: Decrypts an AES-256-GCM encrypted payload
   */
  public static decryptPayload<T = unknown>(
    encrypted: { ciphertext: string; iv: string; tag: string },
    key: string | Buffer,
  ): T | null {
    try {
      const keyBuf =
        Buffer.isBuffer(key) && key.length === 32 ? key : createHash("sha256").update(key).digest();
      const iv = Buffer.from(encrypted.iv, "base64");
      const tag = Buffer.from(encrypted.tag, "base64");
      const decipher = createDecipheriv("aes-256-gcm", keyBuf, iv);
      decipher.setAuthTag(tag);
      let decrypted = decipher.update(encrypted.ciphertext, "base64", "utf8");
      decrypted += decipher.final("utf8");
      return JSON.parse(decrypted) as T;
    } catch {
      return null;
    }
  }

  /**
   * Encrypts a payload using envelope encryption (ephemeral 256-bit DEK wrapped by AWS KMS / GCP KMS / HashiCorp Vault or local KEK).
   */
  public static async encryptWithKmsEnvelope(
    plaintext: string | Buffer,
    kms: KmsEnvelopeConfig,
    aad?: string,
  ): Promise<VaultEnvelopeRecord> {
    const dek = randomBytes(32);
    const keyVersion = kms.keyVersion || "v1";
    let wrappedDek = "";

    if (kms.provider === "vault" && kms.endpoint) {
      const url = `${trimTrailingSlashes(kms.endpoint)}/v1/transit/encrypt/${encodeURIComponent(kms.keyId)}`;
      const res = await fetch(url, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...(kms.authToken ? { "X-Vault-Token": kms.authToken } : {}),
          ...(kms.namespace ? { "X-Vault-Namespace": kms.namespace } : {}),
        },
        body: JSON.stringify({ plaintext: dek.toString("base64") }),
      });
      if (!res.ok) throw new Error(`Vault transit encrypt failed (${res.status})`);
      const json = (await res.json()) as { data?: { ciphertext?: string } };
      if (!json.data?.ciphertext) throw new Error("Vault transit missing ciphertext");
      wrappedDek = json.data.ciphertext;
    } else if (kms.provider === "aws-kms" && kms.endpoint) {
      const res = await fetch(kms.endpoint, {
        method: "POST",
        headers: {
          "Content-Type": "application/x-amz-json-1.1",
          "X-Amz-Target": "TrentService.Encrypt",
          ...(kms.authToken ? { Authorization: `Bearer ${kms.authToken}` } : {}),
        },
        body: JSON.stringify({ KeyId: kms.keyId, Plaintext: dek.toString("base64") }),
      });
      if (!res.ok) throw new Error(`AWS KMS Encrypt failed (${res.status})`);
      const json = (await res.json()) as { CiphertextBlob?: string };
      if (!json.CiphertextBlob) throw new Error("AWS KMS missing CiphertextBlob");
      wrappedDek = json.CiphertextBlob;
    } else if (kms.provider === "gcp-kms" && kms.endpoint) {
      const url = `${trimTrailingSlashes(kms.endpoint)}/${kms.keyId}:encrypt`;
      const res = await fetch(url, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...(kms.authToken ? { Authorization: `Bearer ${kms.authToken}` } : {}),
        },
        body: JSON.stringify({ plaintext: dek.toString("base64") }),
      });
      if (!res.ok) throw new Error(`GCP KMS encrypt failed (${res.status})`);
      const json = (await res.json()) as { ciphertext?: string };
      if (!json.ciphertext) throw new Error("GCP KMS missing ciphertext");
      wrappedDek = json.ciphertext;
    } else {
      const secret = kms.masterWrapSecret || process.env.AGENTSHIELD_KMS_MASTER_KEY;
      if (!secret) throw new Error(`KMS '${kms.provider}' requires endpoint or masterWrapSecret`);
      const kek = deriveLocalKek(secret, keyVersion);
      const wrapIv = randomBytes(12);
      const wrapCipher = createCipheriv("aes-256-gcm", kek, wrapIv);
      const encDek = Buffer.concat([wrapCipher.update(dek), wrapCipher.final()]);
      const wrapTag = wrapCipher.getAuthTag();
      wrappedDek = `${keyVersion}:${wrapIv.toString("base64")}:${wrapTag.toString("base64")}:${encDek.toString("base64")}`;
    }

    const iv = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", dek, iv);
    if (aad) cipher.setAAD(Buffer.from(aad, "utf8"));
    const input = Buffer.isBuffer(plaintext) ? plaintext : Buffer.from(plaintext, "utf8");
    const ciphertext = Buffer.concat([cipher.update(input), cipher.final()]).toString("base64");
    const tag = cipher.getAuthTag().toString("base64");

    return {
      v: 1,
      provider: kms.provider,
      keyId: kms.keyId,
      keyVersion,
      wrappedDek,
      iv: iv.toString("base64"),
      tag,
      ciphertext,
      ...(aad ? { aad } : {}),
    };
  }

  public static async decryptWithKmsEnvelope(
    envelope: VaultEnvelopeRecord,
    kms: KmsEnvelopeConfig,
  ): Promise<Buffer> {
    let dek: Buffer;
    if (kms.provider === "vault" && kms.endpoint) {
      const url = `${trimTrailingSlashes(kms.endpoint)}/v1/transit/decrypt/${encodeURIComponent(kms.keyId)}`;
      const res = await fetch(url, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...(kms.authToken ? { "X-Vault-Token": kms.authToken } : {}),
          ...(kms.namespace ? { "X-Vault-Namespace": kms.namespace } : {}),
        },
        body: JSON.stringify({ ciphertext: envelope.wrappedDek }),
      });
      if (!res.ok) throw new Error(`Vault transit decrypt failed (${res.status})`);
      const json = (await res.json()) as { data?: { plaintext?: string } };
      if (!json.data?.plaintext) throw new Error("Vault decrypt missing plaintext");
      dek = Buffer.from(json.data.plaintext, "base64");
    } else if (kms.provider === "aws-kms" && kms.endpoint) {
      const res = await fetch(kms.endpoint, {
        method: "POST",
        headers: {
          "Content-Type": "application/x-amz-json-1.1",
          "X-Amz-Target": "TrentService.Decrypt",
          ...(kms.authToken ? { Authorization: `Bearer ${kms.authToken}` } : {}),
        },
        body: JSON.stringify({ CiphertextBlob: envelope.wrappedDek, KeyId: kms.keyId }),
      });
      if (!res.ok) throw new Error(`AWS KMS Decrypt failed (${res.status})`);
      const json = (await res.json()) as { Plaintext?: string };
      if (!json.Plaintext) throw new Error("AWS KMS Decrypt missing Plaintext");
      dek = Buffer.from(json.Plaintext, "base64");
    } else if (kms.provider === "gcp-kms" && kms.endpoint) {
      const url = `${trimTrailingSlashes(kms.endpoint)}/${kms.keyId}:decrypt`;
      const res = await fetch(url, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...(kms.authToken ? { Authorization: `Bearer ${kms.authToken}` } : {}),
        },
        body: JSON.stringify({ ciphertext: envelope.wrappedDek }),
      });
      if (!res.ok) throw new Error(`GCP KMS decrypt failed (${res.status})`);
      const json = (await res.json()) as { plaintext?: string };
      if (!json.plaintext) throw new Error("GCP KMS decrypt missing plaintext");
      dek = Buffer.from(json.plaintext, "base64");
    } else {
      const secret = kms.masterWrapSecret || process.env.AGENTSHIELD_KMS_MASTER_KEY;
      if (!secret) throw new Error("Missing masterWrapSecret for local-wrap unwrap");
      const [ver, wIv, wTag, wEnc] = envelope.wrappedDek.split(":");
      const kek = deriveLocalKek(secret, ver || envelope.keyVersion);
      const d = createDecipheriv("aes-256-gcm", kek, Buffer.from(wIv, "base64"));
      d.setAuthTag(Buffer.from(wTag, "base64"));
      dek = Buffer.concat([d.update(Buffer.from(wEnc, "base64")), d.final()]);
    }

    const decipher = createDecipheriv("aes-256-gcm", dek, Buffer.from(envelope.iv, "base64"));
    if (envelope.aad) decipher.setAAD(Buffer.from(envelope.aad, "utf8"));
    decipher.setAuthTag(Buffer.from(envelope.tag, "base64"));
    return Buffer.concat([
      decipher.update(Buffer.from(envelope.ciphertext, "base64")),
      decipher.final(),
    ]);
  }

  public static async rotateKmsEnvelope(
    envelope: VaultEnvelopeRecord,
    kms: KmsEnvelopeConfig,
    newKeyVersion: string,
  ): Promise<VaultEnvelopeRecord> {
    const plain = await VaultInjector.decryptWithKmsEnvelope(envelope, kms);
    return VaultInjector.encryptWithKmsEnvelope(
      plain,
      { ...kms, keyVersion: newKeyVersion },
      envelope.aad,
    );
  }
}
