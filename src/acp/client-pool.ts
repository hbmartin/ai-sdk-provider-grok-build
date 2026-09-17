import { AcpClient, type AcpClientOptions } from "./client.js";
import { AcpError } from "./errors.js";

const identities = new WeakMap<object, number>();
let nextIdentity = 1;

function identity(value: object | undefined): number | undefined {
  if (!value) return undefined;
  let id = identities.get(value);
  if (!id) {
    id = nextIdentity++;
    identities.set(value, id);
  }
  return id;
}

function sortedEnvironment(env: NodeJS.ProcessEnv | undefined) {
  return env
    ? Object.fromEntries(
        Object.entries(env).sort(([left], [right]) =>
          left.localeCompare(right),
        ),
      )
    : undefined;
}

/** A provider-local pool keyed only by options that affect process behavior. */
export class AcpClientPool {
  private readonly clients = new Map<
    string,
    { client: AcpClient; lastUsed: number }
  >();
  private readonly maxClients: number;
  private usageClock = 0;
  private closing = false;
  private closePromise?: Promise<void>;

  constructor(options: { maxClients?: number } = {}) {
    const maxClients = options.maxClients ?? 8;
    if (!Number.isInteger(maxClients) || maxClients <= 0) {
      throw new TypeError("maxClients must be a positive integer.");
    }
    this.maxClients = maxClients;
  }

  acquire(options: AcpClientOptions): AcpClient {
    if (this.closing) {
      throw new AcpError("The Grok Agent provider is closed.", {
        code: "PROVIDER_CLOSED",
      });
    }
    const key = JSON.stringify({
      executable: options.executable,
      args: options.args,
      cwd: options.cwd,
      env: sortedEnvironment(options.env),
      requestTimeoutMs: options.requestTimeoutMs,
      stderrLimit: options.stderrLimit,
      cancelGraceMs: options.cancelGraceMs,
      terminateGraceMs: options.terminateGraceMs,
      killGraceMs: options.killGraceMs,
      authMethod: options.authMethod,
      permissionMode: options.permissionMode,
      alwaysApprove: options.alwaysApprove,
      permissionHandler: identity(options.onPermissionRequest),
      fileSystem: identity(options.fileSystem),
      spawn: identity(options.spawn),
    });
    const existing = this.clients.get(key);
    if (existing?.client.isUsable) {
      existing.lastUsed = ++this.usageClock;
      return existing.client;
    }
    if (existing) {
      this.clients.delete(key);
      void existing.client.dispose();
    }
    for (const [staleKey, entry] of this.clients) {
      if (!entry.client.isUsable) {
        this.clients.delete(staleKey);
        void entry.client.dispose();
      }
    }
    if (this.clients.size >= this.maxClients) {
      const idle = [...this.clients.entries()]
        .filter(([, entry]) => entry.client.isIdle)
        .sort(([, left], [, right]) => left.lastUsed - right.lastUsed)[0];
      if (!idle) {
        throw new AcpError(
          `The Grok Agent client pool reached its ${String(this.maxClients)}-client capacity and all clients are active.`,
          { code: "POOL_CAPACITY_EXCEEDED" },
        );
      }
      this.clients.delete(idle[0]);
      void idle[1].client.dispose();
    }
    const client = new AcpClient(options);
    this.clients.set(key, { client, lastUsed: ++this.usageClock });
    return client;
  }

  async close(): Promise<void> {
    this.closing = true;
    this.closePromise ??= Promise.allSettled(
      [...this.clients.values()].map(
        async ({ client }) => await client.dispose(),
      ),
    ).then(() => {
      this.clients.clear();
    });
    await this.closePromise;
  }
}
