import { createCipheriv, createDecipheriv, createHash, createHmac, randomBytes } from "node:crypto";

export interface SurrogateMapping {
  originalKeyId: string;
  surrogateValue: string;
  provider: "aws" | "github" | "openai" | "generic";
  createdAt: string;
  expiresAt?: string;
  version: number;
}

export interface KeyBrokerConfig {
  backend: "vault" | "kms" | "local_airgapped";
  vaultAddress?: string;
  vaultToken?: string;
  vaultMountPath?: string;
  kmsKeyArn?: string;
  kmsEndpoint?: string;
  kmsAuthToken?: string;
  clusterSecret?: string;
}

export interface IKeyBrokerProvider {
  name: string;
  getSurrogate(keyId: string): Promise<SurrogateMapping | null>;
  setSurrogate(mapping: SurrogateMapping): Promise<void>;
  listSurrogates(): Promise<SurrogateMapping[]>;
}

/**
 * Distributed Cryptographic Key Broker
 * Synchronizes surrogate mappings across distributed cloud container builders
 * via centralized HashiCorp Vault or Cloud KMS broker integration.
 */
export class DistributedKeyBroker {
  private provider: IKeyBrokerProvider;
  private localCache = new Map<string, SurrogateMapping>();
  private clusterKey: Buffer;

  constructor(config: KeyBrokerConfig = { backend: "local_airgapped" }) {
    this.clusterKey = createHash("sha256")
      .update(config.clusterSecret || "agentshield_fleet_cluster_root_key_2026")
      .digest();

    if (config.backend === "vault") {
      this.provider = new VaultKeyBrokerProvider(
        config.vaultAddress,
        config.vaultToken,
        config.vaultMountPath,
      );
    } else if (config.backend === "kms") {
      this.provider = new KmsKeyBrokerProvider(
        config.kmsKeyArn,
        this.clusterKey,
        config.kmsEndpoint,
        config.kmsAuthToken,
      );
    } else {
      this.provider = new LocalAirGappedKeyBrokerProvider(this.clusterKey);
    }
  }

  /**
   * Generates or retrieves a cluster-wide synchronized surrogate for a credential
   */
  public async getOrGenerateSurrogate(
    keyId: string,
    provider: "aws" | "github" | "openai" | "generic" = "generic",
  ): Promise<SurrogateMapping> {
    // 1. Check local cache
    const cached = this.localCache.get(keyId);
    if (cached) return cached;

    // 2. Query remote broker
    const remote = await this.provider.getSurrogate(keyId);
    if (remote) {
      this.localCache.set(keyId, remote);
      return remote;
    }

    // 3. Generate deterministic surrogate using cluster HMAC
    const hmacHash = createHmac("sha256", this.clusterKey).update(keyId).digest("hex");
    let prefix = "CANARY_SEC_";
    if (provider === "aws") prefix = "AKIA_CANARY_";
    if (provider === "github") prefix = "ghp_canary_";
    if (provider === "openai") prefix = "sk-canary-";

    const surrogateValue = `${prefix}${hmacHash.slice(0, 24)}`;
    const mapping: SurrogateMapping = {
      originalKeyId: keyId,
      surrogateValue,
      provider,
      createdAt: new Date().toISOString(),
      version: 1,
    };

    await this.provider.setSurrogate(mapping);
    this.localCache.set(keyId, mapping);
    return mapping;
  }

  public async getSurrogate(keyId: string): Promise<SurrogateMapping | null> {
    return this.provider.getSurrogate(keyId);
  }

  public async listAllSurrogates(): Promise<SurrogateMapping[]> {
    return this.provider.listSurrogates();
  }
}

/**
 * HashiCorp Vault Key Broker Provider (KV v2 HTTP API with local fallback cache)
 */
export class VaultKeyBrokerProvider implements IKeyBrokerProvider {
  public name = "HashiCorp-Vault";
  private store = new Map<string, SurrogateMapping>();
  private vaultAddress?: string;
  private vaultToken?: string;
  private mountPath: string;

  constructor(
    vaultAddress?: string,
    vaultToken?: string,
    mountPath = "secret/data/agentshield/surrogates",
  ) {
    this.vaultAddress = vaultAddress || process.env.VAULT_ADDR;
    this.vaultToken = vaultToken || process.env.VAULT_TOKEN;
    let start = 0;
    let end = mountPath.length;
    while (start < end && mountPath.charCodeAt(start) === 47) start++;
    while (end > start && mountPath.charCodeAt(end - 1) === 47) end--;
    this.mountPath = mountPath.slice(start, end);
  }

  public async getSurrogate(keyId: string): Promise<SurrogateMapping | null> {
    if (this.vaultAddress && this.vaultToken) {
      try {
        let baseEnd = this.vaultAddress.length;
        while (baseEnd > 0 && this.vaultAddress.charCodeAt(baseEnd - 1) === 47) baseEnd--;
        const res = await fetch(
          `${this.vaultAddress.slice(0, baseEnd)}/v1/${this.mountPath}/${encodeURIComponent(keyId)}`,
          {
            headers: { "X-Vault-Token": this.vaultToken },
            signal: AbortSignal.timeout(5000),
          },
        );
        if (res.ok) {
          const body = (await res.json()) as { data?: { data?: SurrogateMapping } };
          if (body.data?.data) return body.data.data;
        }
      } catch {
        // fallback to in-memory cache
      }
    }
    return this.store.get(keyId) || null;
  }

  public async setSurrogate(mapping: SurrogateMapping): Promise<void> {
    this.store.set(mapping.originalKeyId, mapping);
    if (this.vaultAddress && this.vaultToken) {
      await fetch(
        `${this.vaultAddress.replace(/\/+$/, "")}/v1/${this.mountPath}/${encodeURIComponent(mapping.originalKeyId)}`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-Vault-Token": this.vaultToken,
          },
          body: JSON.stringify({ data: mapping }),
          signal: AbortSignal.timeout(5000),
        },
      );
    }
  }

  public async listSurrogates(): Promise<SurrogateMapping[]> {
    return Array.from(this.store.values());
  }
}

/**
 * Cloud KMS Key Broker Provider (Envelope Encryption with optional remote KMS wrap)
 */
export class KmsKeyBrokerProvider implements IKeyBrokerProvider {
  public name = "Cloud-KMS";
  private store = new Map<string, string>(); // Encrypted payloads
  private kmsKeyArn: string;
  private clusterKey: Buffer;
  private kmsEndpoint?: string;
  private kmsAuthToken?: string;

  constructor(
    kmsKeyArn = "arn:aws:kms:us-east-1:123456789012:key/agentshield",
    clusterKey: Buffer = randomBytes(32),
    kmsEndpoint?: string,
    kmsAuthToken?: string,
  ) {
    this.kmsKeyArn = kmsKeyArn;
    this.clusterKey = clusterKey;
    this.kmsEndpoint = kmsEndpoint || process.env.AGENTSHIELD_KMS_ENDPOINT;
    this.kmsAuthToken = kmsAuthToken || process.env.AGENTSHIELD_KMS_TOKEN;
  }

  public async getSurrogate(keyId: string): Promise<SurrogateMapping | null> {
    const raw = this.store.get(keyId);
    if (!raw) return null;

    try {
      const payload = JSON.parse(raw) as {
        ciphertext: string;
        iv: string;
        tag: string;
        wrappedDek?: string;
      };
      let dataKey = this.clusterKey;
      if (payload.wrappedDek && this.kmsEndpoint) {
        const res = await fetch(this.kmsEndpoint, {
          method: "POST",
          headers: {
            "Content-Type": "application/x-amz-json-1.1",
            "X-Amz-Target": "TrentService.Decrypt",
            ...(this.kmsAuthToken ? { Authorization: `Bearer ${this.kmsAuthToken}` } : {}),
          },
          body: JSON.stringify({ CiphertextBlob: payload.wrappedDek, KeyId: this.kmsKeyArn }),
        });
        if (res.ok) {
          const json = (await res.json()) as { Plaintext?: string };
          if (json.Plaintext) dataKey = Buffer.from(json.Plaintext, "base64");
        }
      }
      const iv = Buffer.from(payload.iv, "hex");
      const tag = Buffer.from(payload.tag, "hex");
      const decipher = createDecipheriv("aes-256-gcm", dataKey, iv);
      decipher.setAuthTag(tag);
      let decrypted = decipher.update(payload.ciphertext, "hex", "utf8");
      decrypted += decipher.final("utf8");
      return JSON.parse(decrypted);
    } catch {
      return null;
    }
  }

  public async setSurrogate(mapping: SurrogateMapping): Promise<void> {
    let dataKey = this.clusterKey;
    let wrappedDek: string | undefined;

    if (this.kmsEndpoint) {
      dataKey = randomBytes(32);
      const res = await fetch(this.kmsEndpoint, {
        method: "POST",
        headers: {
          "Content-Type": "application/x-amz-json-1.1",
          "X-Amz-Target": "TrentService.Encrypt",
          ...(this.kmsAuthToken ? { Authorization: `Bearer ${this.kmsAuthToken}` } : {}),
        },
        body: JSON.stringify({ KeyId: this.kmsKeyArn, Plaintext: dataKey.toString("base64") }),
      });
      if (!res.ok) {
        throw new Error(`KMS wrap failed with HTTP ${res.status}`);
      }
      const json = (await res.json()) as { CiphertextBlob?: string };
      wrappedDek = json.CiphertextBlob;
    }

    const iv = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", dataKey, iv);
    let ciphertext = cipher.update(JSON.stringify(mapping), "utf8", "hex");
    ciphertext += cipher.final("hex");
    const tag = cipher.getAuthTag().toString("hex");

    this.store.set(
      mapping.originalKeyId,
      JSON.stringify({
        ciphertext,
        iv: iv.toString("hex"),
        tag,
        arn: this.kmsKeyArn,
        ...(wrappedDek ? { wrappedDek } : {}),
      }),
    );
  }

  public async listSurrogates(): Promise<SurrogateMapping[]> {
    const list: SurrogateMapping[] = [];
    for (const key of this.store.keys()) {
      const item = await this.getSurrogate(key);
      if (item) list.push(item);
    }
    return list;
  }
}

/**
 * Air-Gapped Local Cluster Key Broker
 */
export class LocalAirGappedKeyBrokerProvider implements IKeyBrokerProvider {
  public name = "Air-Gapped-Local";
  private store = new Map<string, SurrogateMapping>();
  private masterKey: Buffer;

  constructor(masterKey: Buffer) {
    this.masterKey = masterKey;
  }

  public async getSurrogate(keyId: string): Promise<SurrogateMapping | null> {
    return this.store.get(keyId) || null;
  }

  public async setSurrogate(mapping: SurrogateMapping): Promise<void> {
    this.store.set(mapping.originalKeyId, mapping);
  }

  public async listSurrogates(): Promise<SurrogateMapping[]> {
    return Array.from(this.store.values());
  }
}
