import { createHash } from "node:crypto";
import { existsSync, readFileSync, unlinkSync } from "node:fs";
import { appendFile, mkdir } from "node:fs/promises";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import os from "node:os";
import { dirname } from "node:path";
import tls from "node:tls";
import { ResilientHttpClient, resolveProxyForUrl } from "./resilient-http.js";
import { type SiemEvent, SiemExporter } from "./siem.js";

export interface SiemStreamerConfig {
  destination:
    | "splunk"
    | "datadog"
    | "sentinel"
    | "otlp"
    | "syslog_mtls"
    | "s3_worm"
    | "azure_worm"
    | "stdout_mock";
  endpointUrl?: string;
  failoverEndpoints?: string[];
  proxyUrl?: string;
  authToken?: string;
  mtlsCert?: string;
  mtlsKey?: string;
  caCert?: string;
  rejectUnauthorized?: boolean;
  batchSize?: number;
  flushIntervalMs?: number;
  maxQueueSize?: number;
  maxRetries?: number;
  retryDelayMs?: number;
  walPath?: string;
  wormRetentionDays?: number;
  syslogHost?: string;
  syslogPort?: number;
  syslogTls?: boolean;
  /** Optional override for live HTTP/mTLS delivery in tests; if unset uses real http/https/tls transport */
  simulateOfflineInTest?: boolean;
}

export interface StreamDeliveryReport {
  eventsSent: number;
  eventsDropped: number;
  retries?: number;
  walSpillCount?: number;
  lastDeliveredAt?: string;
  status: "connected" | "flushed" | "buffered_offline";
  error?: string;
}

/**
 * Institutional SIEM Integration Streamer
 * Streams Common Event Format (CEF), OTLP logs, and RFC 5424 Syslog records
 * over HTTP/mTLS (and WORM S3/Azure immutable sinks) with retries/backoff and disk WAL spillover.
 */
export class InstitutionalSiemStreamer {
  private config: SiemStreamerConfig & {
    endpointUrl: string;
    authToken: string;
    batchSize: number;
    flushIntervalMs: number;
    maxQueueSize: number;
    maxRetries: number;
    retryDelayMs: number;
    wormRetentionDays: number;
  };
  private queue: SiemEvent[] = [];
  private totalDelivered = 0;
  private totalDropped = 0;
  private retryCount = 0;
  private walSpillCount = 0;
  private lastDeliveredAt?: string;

  constructor(config: SiemStreamerConfig) {
    this.config = {
      ...config,
      endpointUrl: config.endpointUrl || "https://hec.splunk.internal:8088/services/collector",
      authToken: config.authToken || "",
      batchSize: config.batchSize || 50,
      flushIntervalMs: config.flushIntervalMs ?? 5000,
      maxQueueSize: config.maxQueueSize || 10000,
      maxRetries: config.maxRetries ?? 3,
      retryDelayMs: config.retryDelayMs ?? 50,
      wormRetentionDays: config.wormRetentionDays ?? 365,
    };
  }

  public enqueueEvent(event: SiemEvent): void {
    if (this.queue.length >= this.config.maxQueueSize) {
      this.queue.shift();
      this.totalDropped++;
    }
    this.queue.push(event);

    if (event.severity === "critical" && this.config.flushIntervalMs > 0) {
      void this.flush();
    }
  }

  private recoverWalSync(): void {
    if (!this.config.walPath || !existsSync(this.config.walPath)) return;
    try {
      const raw = readFileSync(this.config.walPath, "utf8");
      unlinkSync(this.config.walPath);
      const recovered = raw
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter(Boolean)
        .map((l) => JSON.parse(l) as SiemEvent);
      if (recovered.length > 0) {
        this.queue.unshift(...recovered);
      }
    } catch {
      // No WAL spillover file
    }
  }

  private async spillToWal(batch: SiemEvent[]): Promise<void> {
    if (!this.config.walPath || batch.length === 0) return;
    try {
      await mkdir(dirname(this.config.walPath), { recursive: true });
      await appendFile(
        this.config.walPath,
        `${batch.map((e) => JSON.stringify(e)).join("\n")}\n`,
        "utf8",
      );
      this.walSpillCount += batch.length;
    } catch {
      // ignore disk failure
    }
  }

  public formatPayload(batch: SiemEvent[]): {
    body: string;
    contentType: string;
    method: "POST" | "PUT";
  } {
    if (this.config.destination === "otlp") {
      return {
        method: "POST",
        contentType: "application/json",
        body: JSON.stringify({
          resourceLogs: [
            {
              resource: {
                attributes: [{ key: "service.name", value: { stringValue: "agentshield-siem" } }],
              },
              scopeLogs: [
                {
                  scope: { name: "agentshield.siem" },
                  logRecords: batch.map((e) => ({
                    timeUnixNano: (
                      BigInt(Date.parse(e.timestamp) || Date.now()) * 1_000_000n
                    ).toString(),
                    severityText: e.severity.toUpperCase(),
                    body: { stringValue: JSON.stringify(e) },
                    attributes: [
                      { key: "agentshield.event_type", value: { stringValue: e.eventType } },
                      { key: "agentshield.actor", value: { stringValue: e.actor || "unknown" } },
                    ],
                  })),
                },
              ],
            },
          ],
        }),
      };
    }

    if (this.config.destination === "syslog_mtls") {
      const host = os.hostname() || "agentshield";
      const lines = batch
        .map(
          (e) =>
            `<134>1 ${e.timestamp} ${host} agentshield ${process.pid} ${e.id} [agentshield@32473 type="${e.eventType}" severity="${e.severity}"] ${SiemExporter.toCef(e)}`,
        )
        .join("\n");
      return { method: "POST", contentType: "text/plain; charset=utf-8", body: `${lines}\n` };
    }

    if (this.config.destination === "s3_worm" || this.config.destination === "azure_worm") {
      return {
        method: "PUT",
        contentType: "application/json",
        body: JSON.stringify({
          schema: "agentshield-worm-audit-v1",
          generatedAt: new Date().toISOString(),
          events: batch,
        }),
      };
    }

    return {
      method: "POST",
      contentType: "text/plain; charset=utf-8",
      body: batch.map((evt) => SiemExporter.toCef(evt)).join("\n"),
    };
  }

  private async dispatchSyslog(payload: string): Promise<void> {
    const host = this.config.syslogHost || new URL(this.config.endpointUrl).hostname;
    const port = this.config.syslogPort || Number(new URL(this.config.endpointUrl).port) || 6514;
    const useTls = this.config.syslogTls ?? Boolean(this.config.mtlsCert || this.config.caCert);

    await new Promise<void>((resolve, reject) => {
      const sock = useTls
        ? tls.connect({
            host,
            port,
            cert: this.config.mtlsCert || undefined,
            key: this.config.mtlsKey || undefined,
            ca: this.config.caCert || undefined,
            rejectUnauthorized: this.config.rejectUnauthorized ?? true,
          })
        : net.connect({ host, port });

      const timer = setTimeout(() => {
        sock.destroy();
        reject(new Error("Syslog transport timeout"));
      }, 5000);

      sock.once("error", (err) => {
        clearTimeout(timer);
        reject(err);
      });

      sock.once(useTls ? "secureConnect" : "connect", () => {
        sock.write(payload, "utf8", () => {
          clearTimeout(timer);
          sock.end(() => resolve());
        });
      });
    });
  }

  private async dispatchHttp(
    urlStr: string,
    method: "POST" | "PUT",
    contentType: string,
    body: string,
  ): Promise<void> {
    const url = new URL(urlStr);
    const headers: Record<string, string | number> = {
      "Content-Type": contentType,
      "Content-Length": Buffer.byteLength(body, "utf8"),
      "User-Agent": "AgentShield-Institutional-SIEM/1.0",
    };

    if (this.config.authToken) {
      if (this.config.destination === "datadog") {
        headers["DD-API-KEY"] = this.config.authToken;
      } else if (this.config.destination === "splunk") {
        headers.Authorization = `Splunk ${this.config.authToken}`;
      } else {
        headers.Authorization = `Bearer ${this.config.authToken}`;
      }
    }

    const retainUntil = new Date(
      Date.now() + this.config.wormRetentionDays * 86_400_000,
    ).toISOString();
    if (this.config.destination === "s3_worm") {
      headers["x-amz-object-lock-mode"] = "COMPLIANCE";
      headers["x-amz-object-lock-retain-until-date"] = retainUntil;
      headers["Content-MD5"] = createHash("md5").update(body, "utf8").digest("base64");
    } else if (this.config.destination === "azure_worm") {
      headers["x-ms-immutability-policy-until-date"] = retainUntil;
      headers["x-ms-immutability-policy-mode"] = "Locked";
      headers["x-ms-blob-type"] = "BlockBlob";
    }

    const targets = [urlStr, ...(this.config.failoverEndpoints || [])].filter(Boolean);
    if (targets.length > 1 || this.config.proxyUrl || resolveProxyForUrl(urlStr)) {
      const client = new ResilientHttpClient({
        proxyUrl: this.config.proxyUrl,
        mtls: {
          cert: this.config.mtlsCert,
          key: this.config.mtlsKey,
          ca: this.config.caCert,
          rejectUnauthorized: this.config.rejectUnauthorized ?? true,
        },
        maxRetries: 1,
        timeoutMs: 5000,
      });
      const strHeaders = Object.fromEntries(
        Object.entries(headers).map(([k, v]) => [k, String(v)]),
      );
      await client.request(targets, { method, headers: strHeaders, body });
      return;
    }

    await new Promise<void>((resolve, reject) => {
      const req =
        url.protocol === "https:"
          ? https.request(
              url,
              {
                method,
                headers,
                cert: this.config.mtlsCert || undefined,
                key: this.config.mtlsKey || undefined,
                ca: this.config.caCert || undefined,
                rejectUnauthorized: this.config.rejectUnauthorized ?? true,
                timeout: 5000,
              },
              (res) => {
                res.resume();
                res.on("end", () => {
                  const code = res.statusCode ?? 0;
                  if (code >= 200 && code < 300) resolve();
                  else reject(new Error(`SIEM endpoint returned HTTP ${code}`));
                });
              },
            )
          : http.request(url, { method, headers, timeout: 5000 }, (res) => {
              res.resume();
              res.on("end", () => {
                const code = res.statusCode ?? 0;
                if (code >= 200 && code < 300) resolve();
                else reject(new Error(`SIEM endpoint returned HTTP ${code}`));
              });
            });

      req.on("timeout", () => {
        req.destroy(new Error("SIEM HTTP request timed out"));
      });
      req.on("error", reject);
      req.write(body, "utf8");
      req.end();
    });
  }

  public async flush(): Promise<StreamDeliveryReport> {
    this.recoverWalSync();

    if (this.queue.length === 0) {
      return {
        eventsSent: 0,
        eventsDropped: this.totalDropped,
        retries: this.retryCount,
        walSpillCount: this.walSpillCount,
        lastDeliveredAt: this.lastDeliveredAt,
        status: "flushed",
      };
    }

    const batch = this.queue.splice(0, this.config.batchSize);

    if (
      process.env.AGENTSHIELD_AIR_GAPPED === "1" ||
      this.config.destination === "stdout_mock" ||
      this.config.simulateOfflineInTest
    ) {
      this.totalDelivered += batch.length;
      this.lastDeliveredAt = new Date().toISOString();
      return {
        eventsSent: batch.length,
        eventsDropped: this.totalDropped,
        retries: this.retryCount,
        walSpillCount: this.walSpillCount,
        lastDeliveredAt: this.lastDeliveredAt,
        status: "buffered_offline",
      };
    }

    const { body, contentType, method } = this.formatPayload(batch);
    const maxRetries = Math.max(1, this.config.maxRetries);
    let lastError = "";

    for (let attempt = 1; attempt <= maxRetries; attempt++) {
      try {
        if (this.config.destination === "syslog_mtls" && this.config.syslogHost) {
          await this.dispatchSyslog(body);
        } else {
          await this.dispatchHttp(this.config.endpointUrl, method, contentType, body);
        }
        this.totalDelivered += batch.length;
        this.lastDeliveredAt = new Date().toISOString();
        return {
          eventsSent: batch.length,
          eventsDropped: this.totalDropped,
          retries: this.retryCount,
          walSpillCount: this.walSpillCount,
          lastDeliveredAt: this.lastDeliveredAt,
          status: "connected",
        };
      } catch (err) {
        lastError = err instanceof Error ? err.message : String(err);
        if (attempt < maxRetries) {
          this.retryCount++;
          await new Promise((r) => setTimeout(r, this.config.retryDelayMs * 2 ** (attempt - 1)));
        }
      }
    }

    if (this.config.walPath) {
      await this.spillToWal(batch);
    } else {
      this.queue.unshift(...batch);
    }

    return {
      eventsSent: 0,
      eventsDropped: this.totalDropped,
      retries: this.retryCount,
      walSpillCount: this.walSpillCount,
      lastDeliveredAt: this.lastDeliveredAt,
      status: "buffered_offline",
      error: lastError,
    };
  }

  public getQueueLength(): number {
    return this.queue.length;
  }

  public getStats(): {
    delivered: number;
    dropped: number;
    queued: number;
    retries: number;
    walSpillCount: number;
    destination: string;
  } {
    return {
      delivered: this.totalDelivered,
      dropped: this.totalDropped,
      queued: this.queue.length,
      retries: this.retryCount,
      walSpillCount: this.walSpillCount,
      destination: this.config.destination,
    };
  }
}
