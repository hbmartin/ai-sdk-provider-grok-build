import { describe, expect, it } from "vitest";
import { AcpClientPool } from "./client-pool.js";

describe("AcpClientPool", () => {
  it("reuses matching usable clients and separates process-affecting settings", async () => {
    const pool = new AcpClientPool();
    const first = pool.acquire({ executable: "grok", cwd: "/one" });
    expect(pool.acquire({ executable: "grok", cwd: "/one" })).toBe(first);
    expect(pool.acquire({ executable: "grok", cwd: "/two" })).not.toBe(first);
    await pool.close();
  });

  it("replaces disposed clients on the next acquisition", async () => {
    const pool = new AcpClientPool();
    const first = pool.acquire({ executable: "grok" });
    await first.dispose();
    const replacement = pool.acquire({ executable: "grok" });
    expect(replacement).not.toBe(first);
    await pool.close();
  });

  it("replaces clients that have exited on the next acquisition", async () => {
    const failure = Object.assign(new Error("spawn failed"), { code: "EIO" });
    const spawn = () => {
      throw failure;
    };
    const options = { executable: "grok", spawn };
    const pool = new AcpClientPool();
    const first = pool.acquire(options);
    await expect(first.initialize()).rejects.toMatchObject({ code: "EIO" });
    expect(first.isUsable).toBe(false);
    expect(pool.acquire(options)).not.toBe(first);
    await pool.close();
  });

  it("closes idempotently and rejects new acquisitions", async () => {
    const pool = new AcpClientPool();
    pool.acquire({ executable: "grok" });
    await Promise.all([pool.close(), pool.close()]);
    expect(() => pool.acquire({ executable: "grok" })).toThrow(
      "provider is closed",
    );
  });
});
