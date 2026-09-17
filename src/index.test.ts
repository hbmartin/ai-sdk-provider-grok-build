import { describe, expect, it } from "vitest";
import {
  VERSION,
  createGrokAgent,
  createGrokBuild,
  createGrokExec,
} from "./index.js";

describe("package entry point", () => {
  it("exports the synchronized version and all three factories", () => {
    expect(VERSION).toBe("1.1.0");
    expect(createGrokBuild).toBeTypeOf("function");
    expect(createGrokAgent).toBeTypeOf("function");
    expect(createGrokExec).toBeTypeOf("function");
  });
});
