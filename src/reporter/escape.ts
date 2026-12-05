const HTML_ENTITIES = new Map<string, string>([
  ['&', '&amp;'],
  ['<', '&lt;'],
  ['>', '&gt;'],
  ['"', '&quot;'],
  ["'", '&#39;'],
]);

/** Escapes every HTML-significant character. Safe for both text nodes and quoted attribute values. */
export function escapeHtml(value: unknown): string {
  return String(value ?? '').replace(/[&<>"']/g, (character) => HTML_ENTITIES.get(character) ?? character);
}

/**
 * Returns an escaped `href` value for http(s) URLs only.
 *
 * Other schemes (`javascript:`, `data:`, `vbscript:`, relative paths) return `undefined` so
 * callers render them as inert text instead of a clickable link.
 */
export function toSafeHref(rawUrl: string): string | undefined {
  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    return undefined;
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    return undefined;
  }
  return escapeHtml(url.href);
}

/**
 * Neutralizes text that is emitted into Markdown tables or lists: pipes and line breaks would
 * break the table layout, and angle brackets could be interpreted as raw HTML by a renderer.
 */
export function escapeMarkdownText(value: unknown): string {
  return String(value ?? '')
    .replace(/\\/g, '\\\\')
    .replace(/\|/g, '\\|')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/\r?\n/g, ' ');
}
