import type { JsonRpcErrorObject, JsonValue } from "./protocol.js";
import {
  redactSensitiveData,
  redactSensitiveDiagnosticData,
} from "../redact.js";
import {
  ACP_AUTHENTICATION_REQUIRED_CODE,
  JSON_RPC_INTERNAL_ERROR_CODE,
  isLegacyGrokAuthenticationRpcFailure,
} from "./authentication.js";

export interface AcpErrorOptions {
  code?: string;
  cause?: unknown;
  stderr?: string;
  exitCode?: number | null;
  signal?: NodeJS.Signals | null;
  data?: JsonValue;
}

const ANSI_ESCAPE_SEQUENCE =
  // eslint-disable-next-line no-control-regex
  /\x1b(?:\][^\x07\x1b]*(?:\x07|\x1b\\)|\[[0-?]*[ -/]*[@-~])/g;

export function stripAnsiEscapeSequences(raw: string): string {
  return raw.replace(ANSI_ESCAPE_SEQUENCE, "");
}

const MAX_PUBLIC_DIAGNOSTIC_CODE_POINTS = 600;
const MAX_PUBLIC_DIAGNOSTIC_LINES = 5;
const MAX_DIAGNOSTIC_LINE_WORK_CODE_POINTS =
  MAX_PUBLIC_DIAGNOSTIC_CODE_POINTS * 2;
const SANITIZED_STDERR = Symbol("sanitized-stderr");

interface SanitizedStderrDetails {
  multiline: string;
  inline: string;
}

type InternalAcpErrorOptions = AcpErrorOptions & {
  [SANITIZED_STDERR]?: SanitizedStderrDetails;
};

function normalizeDiagnosticLine(
  line: string,
  selection: "start" | "end",
): string {
  const codePoints = Array.from(line);
  const bounded =
    codePoints.length <= MAX_DIAGNOSTIC_LINE_WORK_CODE_POINTS
      ? line
      : selection === "start"
        ? `${codePoints
            .slice(0, MAX_DIAGNOSTIC_LINE_WORK_CODE_POINTS - 1)
            .join("")}…`
        : `…${codePoints
            .slice(-(MAX_DIAGNOSTIC_LINE_WORK_CODE_POINTS - 1))
            .join("")}`;
  return bounded
    .replace(
      // eslint-disable-next-line no-control-regex
      /[\u0000-\u001f\u007f-\u009f]/g,
      " ",
    )
    .trim();
}

export function sanitizeDiagnosticLines(
  raw: string,
  selection: "start" | "end" = "start",
): string[] {
  const split = stripAnsiEscapeSequences(raw).split(/\r\n|\r|\n|\u2028|\u2029/);
  const candidates = selection === "start" ? split : split.reverse();
  const selected: string[] = [];
  for (const line of candidates) {
    const normalized = normalizeDiagnosticLine(line, selection);
    if (!normalized) continue;
    const redacted = redactSensitiveData(normalized);
    if (typeof redacted === "string" && redacted.trim()) {
      selected.push(redacted.trim());
      if (selected.length === MAX_PUBLIC_DIAGNOSTIC_LINES) break;
    }
  }
  return selection === "start" ? selected : selected.reverse();
}

function limitDiagnosticStart(raw: string): string {
  const codePoints = Array.from(raw);
  return codePoints.length > MAX_PUBLIC_DIAGNOSTIC_CODE_POINTS
    ? `${codePoints.slice(0, MAX_PUBLIC_DIAGNOSTIC_CODE_POINTS - 1).join("")}…`
    : raw;
}

/** Sanitizes an agent-provided diagnostic while retaining its leading context. */
export function sanitizeDiagnosticMessage(raw: string): string {
  return limitDiagnosticStart(sanitizeDiagnosticLines(raw, "start").join("; "));
}

function limitDiagnosticEnd(raw: string): string {
  const codePoints = Array.from(raw);
  return codePoints.length > MAX_PUBLIC_DIAGNOSTIC_CODE_POINTS
    ? `…${codePoints.slice(-(MAX_PUBLIC_DIAGNOSTIC_CODE_POINTS - 1)).join("")}`
    : raw;
}

export function sanitizeStderrDetails(raw: string): SanitizedStderrDetails {
  const hasTrailingLineBreak = /(?:\r\n|\r|\n|\u2028|\u2029)$/.test(raw);
  const lines = sanitizeDiagnosticLines(raw, "end");
  const multiline = `${lines.join("\n")}${
    hasTrailingLineBreak && lines.length > 0 ? "\n" : ""
  }`;
  return {
    multiline: limitDiagnosticEnd(multiline),
    inline: limitDiagnosticEnd(lines.join("; ")),
  };
}

export function stderrTail(raw: string): string {
  return sanitizeStderrDetails(raw).inline;
}

export class AcpError extends Error {
  readonly code?: string;
  readonly stderr?: string;
  readonly exitCode?: number | null;
  readonly signal?: NodeJS.Signals | null;
  readonly data?: JsonValue;

  constructor(message: string, options: AcpErrorOptions = {}) {
    super(sanitizeDiagnosticMessage(message), { cause: options.cause });
    this.name = "AcpError";
    this.code = options.code;
    const internalOptions = options as InternalAcpErrorOptions;
    const sanitizedStderr =
      internalOptions[SANITIZED_STDERR] ??
      (options.stderr ? sanitizeStderrDetails(options.stderr) : undefined);
    this.stderr = sanitizedStderr?.multiline || undefined;
    this.exitCode = options.exitCode;
    this.signal = options.signal;
    this.data = redactSensitiveDiagnosticData(options.data);
  }
}

export interface AcpAuthenticationErrorOptions extends AcpErrorOptions {
  authenticationMethod?: string;
  availableAuthenticationMethods?: readonly string[];
}

export class AcpAuthenticationError extends AcpError {
  readonly authenticationMethod?: string;
  readonly availableAuthenticationMethods?: readonly string[];

  constructor(message: string, options: AcpAuthenticationErrorOptions = {}) {
    super(message, {
      ...options,
      code: options.code ?? "AUTHENTICATION_FAILED",
    });
    this.name = "AcpAuthenticationError";
    this.authenticationMethod = options.authenticationMethod;
    this.availableAuthenticationMethods = options.availableAuthenticationMethods
      ? [...options.availableAuthenticationMethods]
      : undefined;
  }
}

export class AcpSpawnError extends AcpError {
  constructor(message: string, options: AcpErrorOptions = {}) {
    super(message, { ...options, code: options.code ?? "SPAWN_FAILED" });
    this.name = "AcpSpawnError";
  }
}

export class AcpProtocolError extends AcpError {
  constructor(message: string, options: AcpErrorOptions = {}) {
    super(message, { ...options, code: options.code ?? "PROTOCOL_ERROR" });
    this.name = "AcpProtocolError";
  }
}

export class AcpJsonRpcError extends AcpProtocolError {
  readonly rpcCode: number;
  readonly rpcMessage: string;
  readonly rpcDiagnostics: readonly string[];
  readonly method: string;

  constructor(
    method: string,
    error: JsonRpcErrorObject,
    options: AcpErrorOptions = {},
  ) {
    const rpcDiagnostics = sanitizeDiagnosticLines(error.message, "start");
    const rpcMessage = limitDiagnosticStart(rpcDiagnostics.join("; "));
    super(`ACP request '${method}' failed (${error.code}): ${rpcMessage}`, {
      ...options,
      code: "JSON_RPC_ERROR",
      data: error.data,
    });
    this.name = "AcpJsonRpcError";
    this.rpcCode = error.code;
    this.rpcMessage = rpcMessage;
    this.rpcDiagnostics = rpcDiagnostics;
    this.method = method;
  }
}

/** @internal Classify canonical ACP auth errors and bounded legacy Grok auth failures. */
export function isAcpAuthenticationRpcError(
  error: unknown,
): error is AcpJsonRpcError {
  return (
    error instanceof AcpJsonRpcError &&
    (error.rpcCode === ACP_AUTHENTICATION_REQUIRED_CODE ||
      (error.rpcCode === JSON_RPC_INTERNAL_ERROR_CODE &&
        isLegacyGrokAuthenticationRpcFailure(
          error.method,
          error.rpcDiagnostics,
        )))
  );
}

export class AcpTimeoutError extends AcpError {
  readonly method: string;
  readonly timeoutMs: number;

  constructor(
    method: string,
    timeoutMs: number,
    options: AcpErrorOptions = {},
  ) {
    super(`ACP request '${method}' timed out after ${timeoutMs}ms`, {
      ...options,
      code: "TIMEOUT",
    });
    this.name = "AcpTimeoutError";
    this.method = method;
    this.timeoutMs = timeoutMs;
  }
}

export class AcpProcessExitError extends AcpError {
  constructor(
    exitCode: number | null,
    signal: NodeJS.Signals | null,
    options: AcpErrorOptions = {},
  ) {
    const status = signal
      ? `signal ${signal}`
      : `exit code ${String(exitCode)}`;
    const sanitizedStderr = options.stderr
      ? sanitizeStderrDetails(options.stderr)
      : undefined;
    const tail = sanitizedStderr?.inline ?? "";
    const stderrSuffix = tail ? ` Stderr tail: ${tail}` : "";
    super(
      `Grok ACP process exited unexpectedly with ${status}.${stderrSuffix}`,
      {
        ...options,
        [SANITIZED_STDERR]: sanitizedStderr,
        code: "PROCESS_EXIT",
        exitCode,
        signal,
      } as InternalAcpErrorOptions,
    );
    this.name = "AcpProcessExitError";
  }
}

export class AcpPermissionError extends AcpError {
  constructor(message: string, options: AcpErrorOptions = {}) {
    super(message, { ...options, code: options.code ?? "PERMISSION_DENIED" });
    this.name = "AcpPermissionError";
  }
}

export function isAcpAuthenticationError(
  error: unknown,
): error is AcpAuthenticationError {
  return error instanceof AcpAuthenticationError;
}

export function isAcpTimeoutError(error: unknown): error is AcpTimeoutError {
  return error instanceof AcpTimeoutError;
}

export interface AcpErrorContext {
  cause?: unknown;
  stderr?: string;
}

/** Creates a fresh error with additional context while preserving its ACP type. */
export function cloneAcpErrorWithContext(
  error: AcpError,
  context: AcpErrorContext,
): AcpError {
  const options: AcpErrorOptions = {
    cause: Object.hasOwn(context, "cause") ? context.cause : error.cause,
    stderr: context.stderr ?? error.stderr,
    code: error.code,
    exitCode: error.exitCode,
    signal: error.signal,
    data: error.data,
  };
  if (error instanceof AcpJsonRpcError) {
    return new AcpJsonRpcError(
      error.method,
      {
        code: error.rpcCode,
        message: error.rpcDiagnostics.join("\n"),
        data: error.data,
      },
      options,
    );
  }
  if (error instanceof AcpAuthenticationError) {
    return new AcpAuthenticationError(error.message, {
      ...options,
      authenticationMethod: error.authenticationMethod,
      availableAuthenticationMethods: error.availableAuthenticationMethods,
    });
  }
  if (error instanceof AcpTimeoutError)
    return new AcpTimeoutError(error.method, error.timeoutMs, options);
  if (error instanceof AcpProcessExitError)
    return new AcpProcessExitError(
      error.exitCode ?? null,
      error.signal ?? null,
      options,
    );
  if (error instanceof AcpSpawnError)
    return new AcpSpawnError(error.message, options);
  if (error instanceof AcpPermissionError)
    return new AcpPermissionError(error.message, options);
  if (error instanceof AcpProtocolError)
    return new AcpProtocolError(error.message, options);
  return new AcpError(error.message, options);
}
