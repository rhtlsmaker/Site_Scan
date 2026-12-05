import { createHash } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import type { PageRecord } from '../types/index.js';

const MAX_SLUG_LENGTH = 80;

/**
 * Writes one Markdown file per page that has extracted content into `archiveDir`.
 * Pages without Markdown content are skipped. Returns the written file paths in page order.
 */
export function archivePages(pages: PageRecord[], archiveDir: string): string[] {
  mkdirSync(archiveDir, { recursive: true });
  const files: string[] = [];
  for (const page of pages) {
    const content = page.content;
    if (content === undefined || content.markdown.trim() === '') {
      continue;
    }
    const filePath = join(archiveDir, archiveFileName(page.normalizedUrl));
    writeFileSync(
      filePath,
      renderArchiveDocument({
        title: content.title || page.meta?.title || '',
        url: page.url,
        fetchedAt: page.fetchedAt,
        contentHash: content.contentHash,
        markdown: content.markdown,
      }),
      'utf8',
    );
    files.push(filePath);
  }
  return files;
}

/**
 * Builds a safe archive file name of the form `<slug>-<hash8>.md`.
 *
 * The slug is a readable rendering of the page URL (host + path + query); the hash is the
 * first 8 hex digits of the SHA-256 of the page's normalized URL, which keeps the name unique
 * per page and stable across scans.
 */
export function archiveFileName(normalizedUrl: string): string {
  const hash8 = createHash('sha256').update(normalizedUrl).digest('hex').slice(0, 8);
  return `${slugifyUrl(normalizedUrl)}-${hash8}.md`;
}

export function slugifyUrl(normalizedUrl: string): string {
  let label = normalizedUrl;
  try {
    const url = new URL(normalizedUrl);
    const port = url.port === '' ? '' : `-${url.port}`;
    label = `${url.hostname}${port}${url.pathname}${url.search}`;
  } catch {
    label = normalizedUrl;
  }
  let slug = label
    .replace(/[^A-Za-z0-9._-]+/g, '-')
    .replace(/-{2,}/g, '-')
    .replace(/^[.-]+/, '')
    .replace(/[.-]+$/, '');
  if (slug.length > MAX_SLUG_LENGTH) {
    slug = slug.slice(0, MAX_SLUG_LENGTH).replace(/-[^\w-]*$/, '');
  }
  return slug === '' ? 'page' : slug;
}

/** Renders YAML front matter followed by the page body. Values are quoted as JSON strings, which are valid YAML. */
export function renderArchiveDocument(document: ArchiveDocument): string {
  const frontMatter = [
    '---',
    `title: ${JSON.stringify(document.title)}`,
    `url: ${JSON.stringify(document.url)}`,
    `fetchedAt: ${JSON.stringify(document.fetchedAt)}`,
    `contentHash: ${JSON.stringify(document.contentHash)}`,
    '---',
    '',
  ].join('\n');
  return `${frontMatter}${document.markdown.replace(/\s+$/, '')}\n`;
}

export interface ArchiveDocument {
  title: string;
  url: string;
  fetchedAt: string;
  contentHash: string;
  markdown: string;
}
