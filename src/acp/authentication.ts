export const ACP_AUTHENTICATION_REQUIRED_CODE = -32000;
export const JSON_RPC_INTERNAL_ERROR_CODE = -32603;

export const GROK_AUTHENTICATION_REMEDIATION =
  "Run 'grok login' to refresh the cached CLI login, or configure XAI_API_KEY.";

const LEGACY_AUTHENTICATION_RPC_METHODS = new Set([
  "authenticate",
  "initialize",
  "session/new",
  "session/load",
  "session/set_config_option",
]);

const LEGACY_AUTHENTICATION_RPC_DIAGNOSTICS = [
  /^\s*(?:(?:internal\s+)?error:\s*)?(?:token|credential)\s+refresh\s+failed\b/i,
  /^\s*(?:(?:internal\s+)?error:\s*)?(?:authentication|login)\s+(?:is\s+)?required\b/i,
  /^\s*(?:(?:internal\s+)?error:\s*)?(?:invalid|expired)\s+access\s+token\b/i,
  /^\s*(?:(?:internal\s+)?error:\s*)?(?:unauthorized|unauthenticated)\s*[.!]?\s*$/i,
  /^\s*(?:(?:internal\s+)?error:\s*)?(?:unauthorized|unauthenticated)\s*:\s*(?:(?:invalid|expired)\s+(?:access\s+)?token|(?:access\s+)?token\s+(?:is\s+)?(?:invalid|expired)|(?:authentication|login)\s+(?:is\s+)?required|please\s+(?:authenticate|log\s+in))[.!]?\s*$/i,
];

export function isLegacyGrokAuthenticationRpcFailure(
  method: string,
  rpcMessage: string,
): boolean {
  return (
    LEGACY_AUTHENTICATION_RPC_METHODS.has(method) &&
    LEGACY_AUTHENTICATION_RPC_DIAGNOSTICS.some((diagnostic) =>
      diagnostic.test(rpcMessage),
    )
  );
}
