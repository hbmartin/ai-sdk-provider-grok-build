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
  private readonly clients = new Map<string, AcpClient>();
  private closing = false;
  private closePromise?: Promise<void>;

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
    if (existing?.isUsable) return existing;
    if (existing) {
      this.clients.delete(key);
      void existing.dispose();
    }
    const client = new AcpClient(options);
    this.clients.set(key, client);
    return client;
  }

  async close(): Promise<void> {
    this.closing = true;
    this.closePromise ??= Promise.allSettled(
      [...this.clients.values()].map(async (client) => await client.dispose()),
    ).then(() => {
      this.clients.clear();
    });
    await this.closePromise;
  }
}
