import type { JsonValue } from "./acp/protocol.js";

const REDACTED = "[REDACTED]";
const TRUNCATED = "[TRUNCATED]";
const TRUNCATED_STRING_SUFFIX = `…${TRUNCATED}`;
const DIAGNOSTIC_DATA_LIMIT_BYTES = 8 * 1024;
const DIAGNOSTIC_DATA_MAX_DEPTH = 8;
const DIAGNOSTIC_DATA_MAX_ENTRIES = 64;
const DIAGNOSTIC_DATA_MAX_NODES = 256;
const DIAGNOSTIC_DATA_MAX_STRING_BYTES = 1024;
const SENSITIVE_KEY =
  /^(?:authorization|proxyAuthorization|apiKey|xaiApiKey|accessToken|refreshToken|idToken|authToken|bearerToken|password|passwd|secret|clientSecret|credential|credentials|privateKey|cookie|setCookie|token)$/i;
const VALUE_COLLECTION_KEY = /^(?:env|environment|headers)$/i;
const SENSITIVE_NAME =
  /(?:authorization|api[_-]?key|access[_-]?token|refresh[_-]?token|password|secret|credential|private[_-]?key|cookie)/i;

function looksLikeStandaloneCredential(
  scheme: string,
  credential: string,
): boolean {
  if (/^(?:sk|xai|gh[pousr]|ya29)[-_]/i.test(credential)) return true;
  if (/^eyJ[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+){1,2}$/.test(credential))
    return true;
  if (scheme.toLowerCase() === "basic") {
    return (
      credential.length >= 8 &&
      /^[A-Za-z0-9+/]+={0,2}$/.test(credential) &&
      /[0-9+/=]/.test(credential)
    );
  }
  return (
    credential.length >= 16 ||
    (credential.length >= 8 &&
      /[0-9]/.test(credential) &&
      /[-._~+/=]/.test(credential))
  );
}

function redactString(value: string): string {
  return value
    .replace(
      /\b(authorization|proxy[_-]?authorization)\s*([:=])(\s*)(?:(Bearer|Basic)\s+)?(?:"[^"]*"|'[^']*'|[^\s,;]+)/gi,
      (
        _match,
        name: string,
        separator: string,
        spacing: string,
        scheme: string | undefined,
      ) =>
        `${name}${separator}${spacing}${scheme ? `${scheme} ` : ""}${REDACTED}`,
    )
    .replace(
      /\b(Bearer|Basic)\s+([^\s,;]+)/gi,
      (match, scheme: string, credential: string) =>
        looksLikeStandaloneCredential(scheme, credential)
          ? `${scheme} ${REDACTED}`
          : match,
    )
    .replace(
      /\b(xai_api_key|api_key|access_token|refresh_token|password|secret)\s*([:=])\s*(?:"[^"]*"|'[^']*'|[^\s,;]+)/gi,
      (_match, name: string, separator: string) =>
        `${name}${separator}${REDACTED}`,
    )
    .replace(
      /\b(https?:\/\/)([^\s/:@]+):([^\s/@]+)@/gi,
      `$1${REDACTED}:${REDACTED}@`,
    );
}

function normalizeKey(key: string): string {
  return key.replace(/[-_\s]/g, "");
}

function visit(
  value: unknown,
  seen: WeakSet<object>,
  redactAllValues = false,
): JsonValue | undefined {
  if (
    value === undefined ||
    typeof value === "function" ||
    typeof value === "symbol"
  )
    return undefined;
  if (value === null || typeof value === "boolean" || typeof value === "number")
    return value;
  if (typeof value === "bigint") return value.toString();
  if (typeof value === "string")
    return redactAllValues ? REDACTED : redactString(value);
  if (typeof value !== "object") return String(value);
  if (seen.has(value)) return "[Circular]";
  seen.add(value);

  if (Array.isArray(value)) {
    const result = value.map(
      (item) => visit(item, seen, redactAllValues) ?? null,
    );
    seen.delete(value);
    return result;
  }

  const source = value as Record<string, unknown>;
  const namedValueIsSensitive =
    typeof source.name === "string" && SENSITIVE_NAME.test(source.name);
  const result: Record<string, JsonValue> = {};
  for (const [key, item] of Object.entries(source)) {
    const normalizedKey = normalizeKey(key);
    if (redactAllValues && key !== "name") {
      result[key] = REDACTED;
      continue;
    }
    if (
      SENSITIVE_KEY.test(normalizedKey) ||
      (key === "value" && (redactAllValues || namedValueIsSensitive))
    ) {
      result[key] = REDACTED;
      continue;
    }
    const redacted = visit(
      item,
      seen,
      VALUE_COLLECTION_KEY.test(normalizedKey),
    );
    if (redacted !== undefined) result[key] = redacted;
  }
  seen.delete(value);
  return result;
}

/** Creates a JSON-compatible copy with credential-bearing fields and strings removed. */
export function redactSensitiveData(value: unknown): JsonValue | undefined {
  return visit(value, new WeakSet());
}

interface DiagnosticVisitState {
  nodes: number;
}

interface DiagnosticVisitResult {
  value: JsonValue;
  truncated: boolean;
}

function serializedBytes(value: JsonValue): number {
  return Buffer.byteLength(JSON.stringify(value), "utf8");
}

function truncateStringToSerializedBytes(
  value: string,
  maxBytes: number,
): string {
  if (serializedBytes(value) <= maxBytes) return value;
  if (serializedBytes(TRUNCATED) > maxBytes) return "";

  const codePoints = Array.from(value);
  let low = 0;
  let high = codePoints.length;
  while (low < high) {
    const middle = Math.ceil((low + high) / 2);
    const candidate = `${codePoints.slice(0, middle).join("")}${TRUNCATED_STRING_SUFFIX}`;
    if (serializedBytes(candidate) <= maxBytes) low = middle;
    else high = middle - 1;
  }
  return `${codePoints.slice(0, low).join("")}${TRUNCATED_STRING_SUFFIX}`;
}

function diagnosticString(
  value: string,
  maxBytes: number,
): DiagnosticVisitResult {
  const redacted = redactString(value);
  const limit = Math.min(maxBytes, DIAGNOSTIC_DATA_MAX_STRING_BYTES);
  const bounded = truncateStringToSerializedBytes(redacted, limit);
  return { value: bounded, truncated: bounded !== redacted };
}

function diagnosticMarker(maxBytes: number): DiagnosticVisitResult {
  return {
    value: truncateStringToSerializedBytes(TRUNCATED, maxBytes),
    truncated: true,
  };
}

function markObjectTruncated(
  result: Record<string, JsonValue>,
  maxBytes: number,
): void {
  result.__truncated__ = true;
  while (serializedBytes(result) > maxBytes) {
    const keys = Object.keys(result);
    let removable: string | undefined;
    for (let index = keys.length - 1; index >= 0; index--) {
      if (keys[index] !== "__truncated__") {
        removable = keys[index];
        break;
      }
    }
    if (!removable) break;
    delete result[removable];
  }
}

function visitDiagnostic(
  value: unknown,
  seen: WeakSet<object>,
  state: DiagnosticVisitState,
  depth: number,
  maxBytes: number,
  redactAllValues = false,
): DiagnosticVisitResult | undefined {
  state.nodes++;
  if (state.nodes > DIAGNOSTIC_DATA_MAX_NODES)
    return diagnosticMarker(maxBytes);
  if (
    value === undefined ||
    typeof value === "function" ||
    typeof value === "symbol"
  ) {
    return undefined;
  }
  if (typeof value === "string") {
    return diagnosticString(redactAllValues ? REDACTED : value, maxBytes);
  }
  if (typeof value === "bigint")
    return diagnosticString(value.toString(), maxBytes);
  if (
    value === null ||
    typeof value === "boolean" ||
    typeof value === "number"
  ) {
    const primitive = value as JsonValue;
    return serializedBytes(primitive) <= maxBytes
      ? { value: primitive, truncated: false }
      : diagnosticMarker(maxBytes);
  }
  if (typeof value !== "object")
    return diagnosticString(String(value), maxBytes);
  if (depth >= DIAGNOSTIC_DATA_MAX_DEPTH || seen.has(value))
    return diagnosticMarker(maxBytes);

  seen.add(value);
  if (Array.isArray(value)) {
    const result: JsonValue[] = [];
    let truncated = value.length > DIAGNOSTIC_DATA_MAX_ENTRIES;
    for (
      let index = 0;
      index < Math.min(value.length, DIAGNOSTIC_DATA_MAX_ENTRIES);
      index++
    ) {
      const child = visitDiagnostic(
        value[index],
        seen,
        state,
        depth + 1,
        Math.max(0, maxBytes - serializedBytes(result) - 1),
        redactAllValues,
      ) ?? { value: null, truncated: false };
      const candidate = [...result, child.value];
      if (serializedBytes(candidate) > maxBytes) {
        truncated = true;
        break;
      }
      result.push(child.value);
      truncated ||= child.truncated;
    }
    if (truncated) {
      while (
        result.length > 0 &&
        serializedBytes([...result, TRUNCATED]) > maxBytes
      ) {
        result.pop();
      }
      if (serializedBytes([...result, TRUNCATED]) <= maxBytes)
        result.push(TRUNCATED);
    }
    seen.delete(value);
    return { value: result, truncated };
  }

  const source = value as Record<string, unknown>;
  const namedValueIsSensitive =
    typeof source.name === "string" && SENSITIVE_NAME.test(source.name);
  const result: Record<string, JsonValue> = {};
  const entries = Object.entries(source);
  let truncated = entries.length > DIAGNOSTIC_DATA_MAX_ENTRIES;
  for (const [rawKey, item] of entries.slice(0, DIAGNOSTIC_DATA_MAX_ENTRIES)) {
    const key = truncateStringToSerializedBytes(
      redactString(rawKey),
      DIAGNOSTIC_DATA_MAX_STRING_BYTES,
    );
    const normalizedKey = normalizeKey(rawKey);
    const child =
      redactAllValues && rawKey !== "name"
        ? { value: REDACTED, truncated: false }
        : SENSITIVE_KEY.test(normalizedKey) ||
            (rawKey === "value" && (redactAllValues || namedValueIsSensitive))
          ? { value: REDACTED, truncated: false }
          : visitDiagnostic(
              item,
              seen,
              state,
              depth + 1,
              Math.max(0, maxBytes - serializedBytes(result) - 1),
              VALUE_COLLECTION_KEY.test(normalizedKey),
            );
    if (!child) continue;
    const candidate = { ...result, [key]: child.value };
    if (serializedBytes(candidate) > maxBytes) {
      truncated = true;
      break;
    }
    result[key] = child.value;
    truncated ||= child.truncated;
  }
  if (truncated) markObjectTruncated(result, maxBytes);
  seen.delete(value);
  return { value: result, truncated };
}

/** Redacts and structurally bounds data retained on public diagnostic errors. */
export function redactSensitiveDiagnosticData(
  value: unknown,
): JsonValue | undefined {
  const result = visitDiagnostic(
    value,
    new WeakSet(),
    { nodes: 0 },
    0,
    DIAGNOSTIC_DATA_LIMIT_BYTES,
  )?.value;
  if (result === undefined) return undefined;
  return serializedBytes(result) <= DIAGNOSTIC_DATA_LIMIT_BYTES
    ? result
    : { __truncated__: true };
}
