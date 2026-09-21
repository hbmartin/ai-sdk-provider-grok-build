import { describe, expect, it } from "vitest";
import {
  redactSensitiveData,
  redactSensitiveDiagnosticData,
} from "./redact.js";

describe("redactSensitiveData", () => {
  it("redacts credential fields, authorization headers, environment values, and inline secrets", () => {
    const redacted = redactSensitiveData({
      token: "top-secret",
      nested: { apiKey: "api-secret", safe: "visible" },
      headers: [
        { name: "Authorization", value: "Bearer header-secret" },
        { name: "X-Trace", value: "also-sensitive-header-value" },
      ],
      env: { MODE: "private-env-value" },
      command: "XAI_API_KEY=command-secret tool --password=pass-secret",
    });
    const serialized = JSON.stringify(redacted);
    for (const secret of [
      "top-secret",
      "api-secret",
      "header-secret",
      "also-sensitive-header-value",
      "private-env-value",
      "command-secret",
      "pass-secret",
    ]) {
      expect(serialized).not.toContain(secret);
    }
    expect(redacted).toMatchObject({
      token: "[REDACTED]",
      nested: { apiKey: "[REDACTED]", safe: "visible" },
    });
  });

  it("distinguishes ordinary authentication prose from credential-shaped values", () => {
    const redacted = redactSensitiveData(
      "Basic auth rejected; Bearer market rejected; " +
        "Bearer\tsk-secret-123; Authorization: Basic dXNlcjpwYXNz",
    );

    expect(redacted).toContain("Basic auth rejected");
    expect(redacted).toContain("Bearer market rejected");
    expect(redacted).not.toContain("sk-secret-123");
    expect(redacted).not.toContain("dXNlcjpwYXNz");
    expect(
      typeof redacted === "string" ? redacted.match(/\[REDACTED\]/g) : [],
    ).toHaveLength(2);
  });

  it("redacts and hard-bounds public diagnostic data", () => {
    const cyclic: Record<string, unknown> = {};
    cyclic.self = cyclic;
    const data = redactSensitiveDiagnosticData({
      authorization: "Bearer sk-diagnostic-secret",
      leading: "preserved",
      payload: "x".repeat(100_000),
      wide: Object.fromEntries(
        Array.from({ length: 100 }, (_, index) => [
          `field-${String(index)}`,
          `value-${String(index)}`,
        ]),
      ),
      deep: {
        one: { two: { three: { four: { five: { six: { seven: {} } } } } } },
      },
      cyclic,
    });
    const serialized = JSON.stringify(data);

    expect(Buffer.byteLength(serialized, "utf8")).toBeLessThanOrEqual(8 * 1024);
    expect(serialized).toContain("preserved");
    expect(serialized).toContain("[REDACTED]");
    expect(serialized).not.toContain("sk-diagnostic-secret");
    expect(serialized).toMatch(/TRUNCATED|__truncated__/);
  });
});
