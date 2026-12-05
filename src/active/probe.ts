import type { ActiveProbeContext, ActiveRequestInit, ActiveResponse } from './types.js';
import { RequestBudgetExceededError } from './http-client.js';
import { ScopeViolationError } from './scope.js';

export { createFinding, requestEvidence, responseEvidence } from './evidence.js';

/** Convert routine connection failures into a miss while preserving control-flow errors. */
export async function probeRequest(
  context: ActiveProbeContext,
  url: string,
  init: ActiveRequestInit = {},
): Promise<ActiveResponse | null> {
  try {
    return await context.client.request(url, init);
  } catch (error) {
    if (
      error instanceof RequestBudgetExceededError
      || context.options.signal?.aborted
      || (error instanceof Error && error.name === 'AbortError')
    ) {
      throw error;
    }
    if (error instanceof ScopeViolationError) return null;
    return null;
  }
}

export function withQueryValue(rawUrl: string, parameter: string, value: string): string {
  const url = new URL(rawUrl);
  url.searchParams.set(parameter, value);
  return url.toString();
}

export function getParameterTargets(context: ActiveProbeContext): Array<{ url: string; parameter: string }> {
  const targets = new Map<string, { url: string; parameter: string }>();
  for (const rawUrl of context.discovery.urls) {
    let url: URL;
    try {
      url = new URL(rawUrl);
    } catch {
      continue;
    }
    for (const [parameter] of url.searchParams) {
      const base = new URL(url);
      base.searchParams.set(parameter, '1');
      const key = `${base.origin}${base.pathname}|${parameter}`;
      if (!targets.has(key)) targets.set(key, { url: base.toString(), parameter });
    }
  }
  for (const form of context.discovery.forms) {
    if (form.method !== 'GET') continue;
    for (const input of form.inputs) {
      if (!input.name || input.type.toLowerCase() === 'password') continue;
      const url = new URL(form.action);
      url.searchParams.set(input.name, input.value || '1');
      const key = `${url.origin}${url.pathname}|${input.name}`;
      if (!targets.has(key)) targets.set(key, { url: url.toString(), parameter: input.name });
    }
  }
  return [...targets.values()].sort((a, b) => `${a.url}${a.parameter}`.localeCompare(`${b.url}${b.parameter}`));
}

export function normalizeBody(body: string): string {
  return body
    .replace(/[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}/gi, '<uuid>')
    .replace(/\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?\b/g, '<timestamp>')
    .replace(/\s+/g, ' ')
    .trim();
}

export function normalizedSimilarity(left: string, right: string): boolean {
  const a = normalizeBody(left);
  const b = normalizeBody(right);
  if (a === b) return true;
  if (!a.length || !b.length) return a === b;
  const aTokens = new Set(a.split(/[\s<>"']+/).filter(Boolean));
  const bTokens = new Set(b.split(/[\s<>"']+/).filter(Boolean));
  if (aTokens.size === 0 || bTokens.size === 0) return aTokens.size === bTokens.size;
  let intersection = 0;
  for (const token of aTokens) if (bTokens.has(token)) intersection += 1;
  const dice = (2 * intersection) / (aTokens.size + bTokens.size);
  const lengthRatio = Math.min(a.length, b.length) / Math.max(a.length, b.length);
  return dice >= 0.9 && lengthRatio >= 0.9;
}

export function uniqueInScopeUrls(context: ActiveProbeContext, values: string[]): string[] {
  return [...new Set(values)]
    .filter((value) => context.client.scope.isInScope(value))
    .sort();
}
