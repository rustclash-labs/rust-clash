// Pure helpers for node cloning, concrete proxy card gating, and sensitive export fallback.

const NON_MANAGEABLE_TYPES = new Set([
  "Selector",
  "URLTest",
  "Fallback",
  "LoadBalance",
  "Direct",
  "Reject",
  "RejectDrop",
  "Pass",
  "Compatible",
]);

/**
 * Generates a unique suggested name for a cloned node:
 * `${sourceName}-copy`, incrementing `-copy-2`, `-copy-3`, ... when taken.
 *
 * @param {string | null | undefined} sourceName
 * @param {Iterable<string>} existingNames
 * @returns {string}
 */
export function suggestClonedNodeName(sourceName, existingNames = []) {
  const base = String(sourceName ?? "").trim() || "node";
  const taken = new Set();
  for (const name of existingNames) {
    const trimmed = String(name ?? "").trim();
    if (trimmed) {
      taken.add(trimmed);
    }
  }

  const firstCandidate = `${base}-copy`;
  if (!taken.has(firstCandidate)) {
    return firstCandidate;
  }

  let index = 2;
  while (taken.has(`${base}-copy-${index}`)) {
    index += 1;
  }
  return `${base}-copy-${index}`;
}

/**
 * Returns `true` only when a proxy card represents a concrete managed node
 * (present in active profile nodes and not a built-in DIRECT/REJECT or policy group).
 *
 * @param {unknown} nodeConfig
 * @param {string | null | undefined} proxyType
 * @returns {boolean}
 */
export function canManageProxyCard(nodeConfig, proxyType) {
  if (!nodeConfig || typeof nodeConfig !== "object") {
    return false;
  }
  if (proxyType && NON_MANAGEABLE_TYPES.has(proxyType)) {
    return false;
  }
  return true;
}

/**
 * Fetches an exported node payload requesting unredacted credentials first,
 * gracefully falling back to redacted export when the controller responds with 403.
 *
 * @template TPayload
 * @param {(nodeName: string, includeSensitive: boolean) => Promise<TPayload>} exportFn
 * @param {string} nodeName
 * @param {(err: unknown) => boolean} isForbiddenError
 * @returns {Promise<{ payload: TPayload; fellBackToRedacted: boolean }>}
 */
export async function resolveExportWithFallback(
  exportFn,
  nodeName,
  isForbiddenError,
) {
  try {
    const payload = await exportFn(nodeName, true);
    return { payload, fellBackToRedacted: false };
  } catch (err) {
    if (isForbiddenError(err)) {
      const payload = await exportFn(nodeName, false);
      return { payload, fellBackToRedacted: true };
    }
    throw err;
  }
}
