import type { JsonRpcErrorObject, JsonValue } from "./protocol.js";
import {
  redactSensitiveDiagnosticData,
  redactSensitiveText,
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
const MAX_DIAGNOSTIC_LINE_STATE_WORK_CODE_UNITS = 8 * 1024;
const SANITIZED_STDERR = Symbol("sanitized-stderr");
const SANITIZED_DIAGNOSTIC_DATA = Symbol("sanitized-diagnostic-data");

interface SanitizedStderrDetails {
  multiline: string;
  inline: string;
}

interface NormalizedDiagnosticLine {
  redactContinuation: boolean;
  sourceIndex: number;
  truncatedAtEnd: boolean;
  value: string;
}

type InternalAcpErrorOptions = AcpErrorOptions & {
  [SANITIZED_DIAGNOSTIC_DATA]?: JsonValue;
  [SANITIZED_STDERR]?: SanitizedStderrDetails;
};

function normalizeDiagnosticLine(
  line: string,
  selection: "start" | "end",
): NormalizedDiagnosticLine {
  const maxCodeUnits = MAX_DIAGNOSTIC_LINE_WORK_CODE_POINTS * 2;
  const window =
    line.length <= maxCodeUnits
      ? line
      : selection === "start"
        ? line.slice(0, maxCodeUnits)
        : line.slice(-maxCodeUnits);
  const codePoints = Array.from(window);
  const truncated =
    window.length !== line.length ||
    codePoints.length > MAX_DIAGNOSTIC_LINE_WORK_CODE_POINTS;
  let bounded = truncated
    ? selection === "start"
      ? codePoints.slice(0, MAX_DIAGNOSTIC_LINE_WORK_CODE_POINTS - 1).join("")
      : codePoints.slice(-(MAX_DIAGNOSTIC_LINE_WORK_CODE_POINTS - 1)).join("")
    : window;
  bounded = bounded
    .replace(
      // eslint-disable-next-line no-control-regex
      /[\u0000-\u001f\u007f-\u009f]/g,
      " ",
    )
    .trim();
  const continuationProbe = "\u0000";
  const redactContinuation =
    truncated &&
    (selection === "start" ||
      !redactSensitiveText(`${bounded}\n${continuationProbe}`).endsWith(
        continuationProbe,
      ));
  if (truncated && selection === "end") {
    bounded = "…[REDACTED]";
  }
  return {
    redactContinuation,
    sourceIndex: -1,
    truncatedAtEnd: truncated && selection === "start",
    value: bounded,
  };
}

function credentialContinuationLines(
  lines: readonly string[],
  selectedIndexes: ReadonlySet<number>,
): ReadonlyMap<number, string> {
  const redacted = new Map<number, string>();
  let inPrivateKey = false;
  let sensitiveQuote: '"' | "'" | undefined;
  let sensitiveBlockIndent: number | undefined;
  let pendingValue = false;
  let pendingAuthorization = false;
  let pendingValueShouldBeMasked = false;
  let authorizationContinuation = false;
  let authorizationSchemeNeedsParameter = false;
  let uncertainSensitiveBlock = false;
  const mark = (index: number, replacement = "[REDACTED]"): void => {
    if (selectedIndexes.has(index)) redacted.set(index, replacement);
  };
  const findUnclosedQuote = (value: string): '"' | "'" | undefined => {
    let quote: '"' | "'" | undefined;
    let escaped = false;
    for (let offset = 0; offset < value.length; offset++) {
      const character = value[offset];
      if (quote) {
        if (escaped) {
          escaped = false;
        } else if (character === "\\") {
          escaped = true;
        } else if (
          character === "'" &&
          quote === "'" &&
          value[offset + 1] === "'"
        ) {
          offset++;
        } else if (character === quote) {
          quote = undefined;
        }
      } else if (
        (character === '"' || character === "'") &&
        (offset === 0 || /[\s=,:;]/.test(value[offset - 1] ?? ""))
      ) {
        quote = character;
      }
    }
    return quote;
  };
  const findClosingQuote = (value: string, quote: '"' | "'"): number => {
    let escaped = false;
    for (let offset = 0; offset < value.length; offset++) {
      const character = value[offset];
      if (escaped) {
        escaped = false;
      } else if (character === "\\") {
        escaped = true;
      } else if (
        character === "'" &&
        quote === "'" &&
        value[offset + 1] === "'"
      ) {
        offset++;
      } else if (character === quote) {
        return offset;
      }
    }
    return -1;
  };

  for (let index = 0; index < lines.length; index++) {
    const rawLine = lines[index] ?? "";
    const scannerWindowCodeUnits = MAX_DIAGNOSTIC_LINE_STATE_WORK_CODE_UNITS;
    const scannerHalfWindowCodeUnits = scannerWindowCodeUnits / 2;
    const hasBlindMiddle = rawLine.length > scannerWindowCodeUnits;
    const workWindow = !hasBlindMiddle
      ? rawLine
      : `${rawLine.slice(0, scannerHalfWindowCodeUnits)} ${rawLine.slice(-scannerHalfWindowCodeUnits)}`;
    const spaceNormalizedCandidate = workWindow.replace(
      // eslint-disable-next-line no-control-regex
      /[\u0000-\u001f\u007f-\u009f]/g,
      " ",
    );
    const controlStrippedCandidate = workWindow.replace(
      // eslint-disable-next-line no-control-regex
      /[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/g,
      "",
    );
    const sensitiveLabel =
      /(?:^|[^A-Za-z0-9_])["']?(?:authorization|proxy[_-]?authorization|xai[_-]?api[_-]?key|api[_-]?key|access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|bearer[_-]?token|password|passwd|secret|client[_-]?secret|credentials?|private[_-]?key|cookie|set[_-]?cookie|token)["']?\s*[:=]/i;
    const privateKeyMarker =
      /-----(?:BEGIN|END)[^\r\n]*PRIVATE KEY[^\r\n]*?-----/i;
    const controlJoinedSensitiveBoundary =
      (!sensitiveLabel.test(spaceNormalizedCandidate) &&
        sensitiveLabel.test(controlStrippedCandidate)) ||
      (!privateKeyMarker.test(spaceNormalizedCandidate) &&
        privateKeyMarker.test(controlStrippedCandidate));
    const candidate = controlStrippedCandidate;
    const trimmed = candidate.trim();
    const beginsIndented = /^[ \t]/.test(candidate);
    const beginsPrivateKey =
      /-----BEGIN[^\r\n]*PRIVATE KEY[^\r\n]*?-----/i.test(candidate);
    const endsPrivateKey = /-----END[^\r\n]*PRIVATE KEY[^\r\n]*?-----/i.test(
      candidate,
    );

    if (controlJoinedSensitiveBoundary) mark(index);

    if (uncertainSensitiveBlock) {
      mark(index);
      if (endsPrivateKey) {
        uncertainSensitiveBlock = false;
        const endMarker = /-----END[^\r\n]*PRIVATE KEY[^\r\n]*?-----/i.exec(
          candidate,
        );
        if (
          endMarker &&
          candidate.slice(endMarker.index + endMarker[0].length).trim()
        ) {
          pendingValue = true;
          pendingAuthorization = false;
          pendingValueShouldBeMasked = true;
        }
      }
      continue;
    }
    if (hasBlindMiddle) {
      mark(index);
      uncertainSensitiveBlock = true;
      continue;
    }
    if (sensitiveQuote) {
      const activeQuote = sensitiveQuote;
      const closingQuote = findClosingQuote(candidate, activeQuote);
      mark(
        index,
        closingQuote >= 0 ? `[REDACTED]${activeQuote}` : "[REDACTED]",
      );
      if (closingQuote >= 0) {
        sensitiveQuote = undefined;
        if (candidate.slice(closingQuote + 1).trim()) {
          pendingValue = true;
          pendingAuthorization = false;
          pendingValueShouldBeMasked = true;
        }
      }
      continue;
    }
    if (inPrivateKey) {
      mark(
        index,
        endsPrivateKey ? "[REDACTED]-----END PRIVATE KEY-----" : "[REDACTED]",
      );
      if (endsPrivateKey) {
        inPrivateKey = false;
        const endMarker = /-----END[^\r\n]*PRIVATE KEY[^\r\n]*?-----/i.exec(
          candidate,
        );
        if (
          endMarker &&
          candidate.slice(endMarker.index + endMarker[0].length).trim()
        ) {
          pendingValue = true;
          pendingAuthorization = false;
          pendingValueShouldBeMasked = true;
        }
      }
      continue;
    }
    if (beginsPrivateKey) {
      mark(index);
      inPrivateKey = !endsPrivateKey;
      pendingValue = false;
      pendingAuthorization = false;
      pendingValueShouldBeMasked = false;
      if (endsPrivateKey) {
        const endMarker = /-----END[^\r\n]*PRIVATE KEY[^\r\n]*?-----/i.exec(
          candidate,
        );
        if (
          endMarker &&
          candidate.slice(endMarker.index + endMarker[0].length).trim()
        ) {
          pendingValue = true;
          pendingValueShouldBeMasked = true;
        }
      }
      continue;
    }
    if (endsPrivateKey) {
      for (const selectedIndex of selectedIndexes) {
        if (selectedIndex <= index) {
          redacted.set(selectedIndex, "[REDACTED]");
        }
      }
      const endMarker = /-----END[^\r\n]*PRIVATE KEY[^\r\n]*?-----/i.exec(
        candidate,
      );
      if (
        endMarker &&
        candidate.slice(endMarker.index + endMarker[0].length).trim()
      ) {
        pendingValue = true;
        pendingAuthorization = false;
        pendingValueShouldBeMasked = true;
      }
      continue;
    }
    if (sensitiveBlockIndent !== undefined) {
      if (!trimmed) {
        mark(index);
        continue;
      }
      const indentation = candidate.match(/^[ \t]*/)?.[0].length ?? 0;
      if (indentation > sensitiveBlockIndent) {
        mark(index);
        continue;
      }
      sensitiveBlockIndent = undefined;
    }
    const sensitiveAssignment =
      /(?:^|[^A-Za-z0-9_])["']?(?:authorization|proxy[_-]?authorization|xai[_-]?api[_-]?key|api[_-]?key|access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|bearer[_-]?token|password|passwd|secret|client[_-]?secret|credentials?|private[_-]?key|cookie|set[_-]?cookie|token)["']?\s*[:=]\s*(.*)$/i.exec(
        candidate,
      );
    const hasTerminalSensitiveLabel =
      /(?:^|[^A-Za-z0-9_])["']?(?:authorization|proxy[_-]?authorization|xai[_-]?api[_-]?key|api[_-]?key|access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|bearer[_-]?token|password|passwd|secret|client[_-]?secret|credentials?|private[_-]?key|cookie|set[_-]?cookie|token)["']?\s*[:=]\s*$/i.test(
        candidate,
      );
    const hasTerminalAuthorizationLabel =
      /(?:^|[^A-Za-z0-9_])["']?(?:authorization|proxy[_-]?authorization)["']?\s*[:=]\s*$/i.test(
        candidate,
      );
    const hasEmptyAuthorizationParameter =
      /^[,;]?\s*[!#$%&'*+\-.^_`|~0-9A-Za-z]+\s*=\s*$/.test(trimmed);
    if (
      /^[|>](?:(?:[+-][1-9]?)|(?:[1-9][+-]?))?\s*(?:#.*)?$/.test(
        sensitiveAssignment?.[1] ?? "",
      )
    ) {
      sensitiveBlockIndent = candidate.match(/^[ \t]*/)?.[0].length ?? 0;
      pendingValue = false;
      pendingAuthorization = false;
      pendingValueShouldBeMasked = false;
      authorizationContinuation = false;
      authorizationSchemeNeedsParameter = false;
      continue;
    }
    sensitiveQuote = findUnclosedQuote(sensitiveAssignment?.[1] ?? "");
    if (sensitiveQuote) {
      pendingValue = false;
      pendingAuthorization = false;
      pendingValueShouldBeMasked = false;
      authorizationContinuation = false;
      authorizationSchemeNeedsParameter = false;
      continue;
    }
    if (pendingValue) {
      if (!trimmed) continue;
      if (pendingValueShouldBeMasked) mark(index);
      sensitiveQuote = findUnclosedQuote(trimmed);
      if (hasTerminalSensitiveLabel) {
        pendingValue = true;
        pendingAuthorization = hasTerminalAuthorizationLabel;
        pendingValueShouldBeMasked = true;
        continue;
      }
      authorizationContinuation = pendingAuthorization;
      authorizationSchemeNeedsParameter =
        pendingAuthorization && /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/.test(trimmed);
      pendingValue = false;
      pendingAuthorization = false;
      pendingValueShouldBeMasked = false;
      continue;
    }
    if (authorizationSchemeNeedsParameter) {
      if (!trimmed) continue;
      mark(index);
      sensitiveQuote = findUnclosedQuote(trimmed);
      if (hasTerminalSensitiveLabel || hasEmptyAuthorizationParameter) {
        pendingValue = true;
        pendingAuthorization = hasTerminalAuthorizationLabel;
        pendingValueShouldBeMasked = true;
        authorizationSchemeNeedsParameter = false;
        continue;
      }
      authorizationSchemeNeedsParameter = false;
      authorizationContinuation =
        beginsIndented ||
        /^[,;]?\s*[!#$%&'*+\-.^_`|~0-9A-Za-z]+\s*=/.test(trimmed);
      continue;
    }
    if (authorizationContinuation) {
      if (!trimmed) {
        authorizationContinuation = false;
        continue;
      }
      if (
        beginsIndented ||
        /^[,;]?\s*[!#$%&'*+\-.^_`|~0-9A-Za-z]+\s*=/.test(trimmed)
      ) {
        mark(index);
        sensitiveQuote = findUnclosedQuote(trimmed);
        if (hasTerminalSensitiveLabel || hasEmptyAuthorizationParameter) {
          pendingValue = true;
          pendingAuthorization = hasTerminalAuthorizationLabel;
          pendingValueShouldBeMasked = true;
        }
        continue;
      }
      authorizationContinuation = false;
    }

    const isAuthorization =
      /(?:^|[^A-Za-z0-9_])["']?(?:authorization|proxy[_-]?authorization)["']?\s*[:=]/i.test(
        candidate,
      );
    const hasBareAuthorizationScheme =
      /(?:^|[^A-Za-z0-9_])["']?(?:authorization|proxy[_-]?authorization)["']?\s*[:=]\s*[!#$%&'*+\-.^_`|~0-9A-Za-z]+\s*$/i.test(
        candidate,
      );
    const isLabelOnly = hasTerminalSensitiveLabel;
    if (isLabelOnly) {
      pendingValue = true;
      pendingAuthorization = hasTerminalAuthorizationLabel;
      pendingValueShouldBeMasked =
        !hasTerminalAuthorizationLabel || !selectedIndexes.has(index);
    } else if (isAuthorization) {
      authorizationContinuation = true;
      authorizationSchemeNeedsParameter = hasBareAuthorizationScheme;
    }
  }
  return redacted;
}

export function sanitizeDiagnosticLines(
  raw: string,
  selection: "start" | "end" = "start",
): string[] {
  const split = stripAnsiEscapeSequences(raw).split(/\r\n|\r|\n|\u2028|\u2029/);
  const selected: NormalizedDiagnosticLine[] = [];
  const targetLines =
    MAX_PUBLIC_DIAGNOSTIC_LINES + (selection === "end" ? 1 : 0);
  for (let offset = 0; offset < split.length; offset++) {
    const index = selection === "start" ? offset : split.length - offset - 1;
    const line = split[index];
    if (line === undefined) continue;
    const normalized = normalizeDiagnosticLine(line, selection);
    if (!normalized.value) continue;
    selected.push({ ...normalized, sourceIndex: index });
    if (selected.length === targetLines) break;
  }
  if (selection === "end") selected.reverse();
  const redactWholeLineMarker = "\u0000";
  let redactContinuation = false;
  const continuationLines = credentialContinuationLines(
    split,
    new Set(selected.map((line) => line.sourceIndex)),
  );
  const prepared = selected.map((line) => {
    const continuationReplacement = continuationLines.get(line.sourceIndex);
    let value = continuationReplacement
      ? continuationReplacement
      : line.truncatedAtEnd
        ? `${redactSensitiveText(line.value, { truncatedAtEnd: true })}…`
        : line.value;
    if (redactContinuation) value = `${redactWholeLineMarker}${value}`;
    redactContinuation = line.redactContinuation;
    return value;
  });
  const redacted = redactSensitiveText(prepared.join("\n"))
    .split("\n")
    .map((line) =>
      line.startsWith(redactWholeLineMarker) ? "[REDACTED]" : line.trim(),
    )
    .filter(Boolean);
  return selection === "end" && redacted.length > MAX_PUBLIC_DIAGNOSTIC_LINES
    ? redacted.slice(-MAX_PUBLIC_DIAGNOSTIC_LINES)
    : redacted.slice(0, MAX_PUBLIC_DIAGNOSTIC_LINES);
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
    this.data = Object.hasOwn(internalOptions, SANITIZED_DIAGNOSTIC_DATA)
      ? internalOptions[SANITIZED_DIAGNOSTIC_DATA]
      : redactSensitiveDiagnosticData(options.data);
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
  const options: InternalAcpErrorOptions = {
    cause: Object.hasOwn(context, "cause") ? context.cause : error.cause,
    stderr: context.stderr ?? error.stderr,
    code: error.code,
    exitCode: error.exitCode,
    signal: error.signal,
    data: error.data,
    [SANITIZED_DIAGNOSTIC_DATA]: error.data,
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
