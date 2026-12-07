/**
 * Shared protected credential file path matchers and URI normalization helpers
 * used across shell sandbox, OS kernel confinement, and MCP request inspection.
 */

/**
 * Strips URI scheme (`file://`), query/fragment, and percent-encoding to obtain
 * a canonical forward-slash path for protected-file inspection.
 */
export function normalizeResourcePath(input: string): string {
  let decoded = input;
  try {
    decoded = decodeURIComponent(input);
  } catch {
    decoded = input;
  }

  let normalized = decoded.trim();
  if (/^file:\/\//i.test(normalized)) {
    normalized = normalized.replace(/^file:\/\/(?:localhost)?/i, "");
    const queryIdx = normalized.indexOf("?");
    const hashIdx = normalized.indexOf("#");
    const cutIdx =
      queryIdx !== -1 && hashIdx !== -1 ? Math.min(queryIdx, hashIdx) : Math.max(queryIdx, hashIdx);
    if (cutIdx !== -1) {
      normalized = normalized.slice(0, cutIdx);
    }
  }

  return normalized.replace(/\\/g, "/");
}

export const PROTECTED_CREDENTIAL_PATH_PATTERNS: ReadonlyArray<RegExp> = [
  /(?:^|[\s'"\/=:<])\.env(?:\.(?!(?:example|sample|template)(?:$|['"\s|;&><]))[a-zA-Z0-9_\-]+)?(?:$|['"\s|;&><])/i,
  /(?:^|[\s'"\/=:<])(?:id_rsa|id_ed25519|id_ecdsa)(?!\.pub(?:$|['"\s|;&><]))(?:\.[a-zA-Z0-9_\-]+)?(?:$|['"\s|;&><])/i,
  /(?:^|[\s'"\/=:<~])\.ssh\//i,
  /(?:^|[\s'"\/=:<~])\.aws\//i,
  /(?:^|[\s'"\/=:<~])\.gnupg\//i,
  /(?:^|[\s'"\/=:<~])\.config\/gcloud(?:$|['"\s|;&><\/])/i,
  /(?:^|[\s'"\/=:<~])\.(?:npmrc|netrc)(?:$|['"\s|;&><])/i,
  /\/etc\/(?:shadow|passwd|master\.passwd)(?:$|['"\s|;&><])/i,
];

/**
 * Returns the source of the first matching protected credential path pattern,
 * or undefined when the input does not reference a restricted path or URI.
 */
export function matchProtectedFilePath(input: string): string | undefined {
  const normalized = normalizeResourcePath(input);
  for (const pattern of PROTECTED_CREDENTIAL_PATH_PATTERNS) {
    if (pattern.test(normalized)) {
      return pattern.source;
    }
  }
  return undefined;
}

/**
 * Recursively inspects any nested parameter value (strings, arrays, objects)
 * for references to protected credential paths or resource URIs.
 */
export function findProtectedFileInParams(value: unknown): string | undefined {
  if (typeof value === "string") {
    return matchProtectedFilePath(value) ? value : undefined;
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      const hit = findProtectedFileInParams(item);
      if (hit) return hit;
    }
    return undefined;
  }
  if (value && typeof value === "object") {
    for (const entry of Object.values(value)) {
      const hit = findProtectedFileInParams(entry);
      if (hit) return hit;
    }
  }
  return undefined;
}
