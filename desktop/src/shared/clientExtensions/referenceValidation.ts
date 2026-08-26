import type { ReferenceSearchResult, ReferenceTarget } from "./types";

const MAX_REFERENCE_RESULTS = 100;
const MAX_REFERENCE_LABEL_LENGTH = 200;
const REFERENCE_TOKEN = /^[a-z0-9][a-z0-9._:-]{0,127}$/i;

function safeHttpsUrl(value: string): URL | null {
  try {
    const url = new URL(value);
    return url.protocol === "https:" && !url.username && !url.password
      ? url
      : null;
  } catch {
    return null;
  }
}

export function normalizeReferenceTarget(
  value: ReferenceTarget,
): ReferenceTarget | null {
  const href = safeHttpsUrl(value.href);
  if (
    !href ||
    !REFERENCE_TOKEN.test(value.id) ||
    !REFERENCE_TOKEN.test(value.kind) ||
    !Number.isSafeInteger(value.version) ||
    value.version < 1
  ) {
    return null;
  }
  return {
    href: href.toString(),
    id: value.id,
    kind: value.kind,
    version: value.version,
  };
}

function boundedLabel(value: string | null | undefined): string | null {
  const label = value?.trim();
  return label ? label.slice(0, MAX_REFERENCE_LABEL_LENGTH) : null;
}

/** Normalize authorized provider results before they reach the shared composer. */
export function normalizeReferenceSearchResults(
  values: readonly ReferenceSearchResult[],
  limit: number,
): ReferenceSearchResult[] {
  const boundedLimit = Math.max(0, Math.min(limit, MAX_REFERENCE_RESULTS));
  const seen = new Set<string>();
  const results: ReferenceSearchResult[] = [];
  for (const value of values) {
    const reference = normalizeReferenceTarget(value.reference);
    const displayName = boundedLabel(value.displayName);
    if (!reference || !displayName || seen.has(reference.href)) continue;
    const iconUrl = value.iconUrl
      ? safeHttpsUrl(value.iconUrl)?.toString()
      : null;
    results.push({
      reference,
      displayName,
      secondaryLabel: boundedLabel(value.secondaryLabel),
      iconUrl,
    });
    seen.add(reference.href);
    if (results.length >= boundedLimit) break;
  }
  return results;
}

/** Persist only the opaque HTTPS address; hydrated titles stay viewer-local. */
export function referenceInsertionText(reference: ReferenceTarget): string {
  const normalized = normalizeReferenceTarget(reference);
  if (!normalized) throw new Error("Invalid resource reference");
  return `${normalized.href} `;
}
