import { createHash } from 'node:crypto';
import * as cheerio from 'cheerio';
import type { CheerioAPI } from 'cheerio';
import type { AnyNode, Document, Element, Text } from 'domhandler';
import type { ExtractedContent, IContentExtractor } from '../types/index.js';
import { resolveUrl } from './util.js';

/** Noise elements removed before extraction (fresh cheerio instance per call). */
const NOISE_SELECTOR = 'script, style, noscript, nav, footer, aside, svg, template, iframe';

const BLOCK_TAGS = new Set([
  'address', 'article', 'blockquote', 'br', 'dd', 'div', 'dl', 'dt', 'fieldset',
  'figcaption', 'figure', 'form', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'header',
  'hr', 'li', 'main', 'ol', 'p', 'pre', 'section', 'table', 'tbody', 'td',
  'tfoot', 'th', 'thead', 'tr', 'ul',
]);

const INLINE_TAGS = new Set([
  'a', 'abbr', 'b', 'bdi', 'bdo', 'cite', 'code', 'del', 'dfn', 'em', 'i',
  'img', 'ins', 'kbd', 'label', 'mark', 'q', 's', 'samp', 'small', 'span',
  'strong', 'sub', 'sup', 'time', 'u', 'var', 'wbr',
]);

// DOM nodeType constants (numeric guards avoid string-enum comparisons;
// domhandler is imported type-only and erased at compile time).
function isTextNode(node: AnyNode): node is Text {
  return node.nodeType === 3;
}
function isElementNode(node: AnyNode): node is Element {
  return node.nodeType === 1;
}
function isDocumentNode(node: AnyNode): node is Document {
  return node.nodeType === 9;
}

/**
 * Boilerplate-free content extraction: clean text + structured Markdown +
 * wordCount + deterministic SHA-256 contentHash over whitespace-normalized text.
 */
export class ContentExtractor implements IContentExtractor {
  extract(html: string, url: string): ExtractedContent {
    const $ = cheerio.load(html);
    const title = $('title').first().text().trim();
    $(NOISE_SELECTOR).remove();

    const root = this.selectRoot($);
    const text = root !== undefined ? this.renderText(root) : '';
    const rawBase = $('base[href]').first().attr('href')?.trim();
    const resolvedBase = rawBase === undefined || rawBase === '' ? undefined : resolveUrl(rawBase, url);
    const markdownBase =
      resolvedBase !== undefined && /^https?:\/\//i.test(resolvedBase) ? resolvedBase : url;
    const markdown = root !== undefined ? this.renderMarkdown($, root, markdownBase) : '';

    const normalizedText = text.replace(/\s+/g, ' ').trim();
    const wordCount = normalizedText === '' ? 0 : normalizedText.split(' ').length;
    const contentHash = createHash('sha256').update(normalizedText).digest('hex');

    return { title, text, markdown, wordCount, contentHash };
  }

  /** Prefer <main>, then <article>, then <body>; fall back to the document root. */
  private selectRoot($: CheerioAPI): AnyNode | undefined {
    const main = $('main').first().get(0);
    if (main !== undefined) return main;
    const article = $('article').first().get(0);
    if (article !== undefined) return article;
    const body = $('body').first().get(0);
    if (body !== undefined) return body;
    return $.root().get(0);
  }

  private renderText(root: AnyNode): string {
    const out: string[] = [];
    this.collectText(root, out);
    return out
      .join('')
      .split('\n')
      .map((line) => line.replace(/\s+/g, ' ').trim())
      .filter((line) => line !== '')
      .join('\n');
  }

  private collectText(node: AnyNode, out: string[]): void {
    if (isTextNode(node)) {
      out.push(node.data);
      return;
    }
    if (isElementNode(node)) {
      const tag = node.tagName.toLowerCase();
      if (tag === 'br') {
        out.push('\n');
        return;
      }
      const block = BLOCK_TAGS.has(tag);
      if (block) out.push('\n');
      for (const child of node.children) this.collectText(child, out);
      if (block) out.push('\n');
      return;
    }
    if (isDocumentNode(node)) {
      for (const child of node.children) this.collectText(child, out);
    }
  }

  private renderMarkdown($: CheerioAPI, root: AnyNode, baseUrl: string): string {
    const out: string[] = [];
    const children = isElementNode(root) || isDocumentNode(root) ? root.children : [];
    for (const child of children) this.renderBlock($, child, baseUrl, out);
    return out.join('').replace(/\n{3,}/g, '\n\n').trim();
  }

  private renderBlock($: CheerioAPI, node: AnyNode, baseUrl: string, out: string[]): void {
    if (isTextNode(node)) {
      const text = node.data.replace(/\s+/g, ' ').trim();
      if (text !== '') out.push(`${text}\n\n`);
      return;
    }
    if (!isElementNode(node)) {
      if (isDocumentNode(node)) {
        for (const child of node.children) this.renderBlock($, child, baseUrl, out);
      }
      return;
    }

    const tag = node.tagName.toLowerCase();

    if (/^h[1-6]$/.test(tag)) {
      const level = Number(tag.slice(1));
      const content = this.renderInline($, node.children, baseUrl).trim();
      if (content !== '') out.push(`${'#'.repeat(level)} ${content}\n\n`);
      return;
    }

    switch (tag) {
      case 'p': {
        const content = this.renderInline($, node.children, baseUrl).trim();
        if (content !== '') out.push(`${content}\n\n`);
        return;
      }
      case 'ul':
      case 'ol': {
        const list = this.renderList($, node, baseUrl, '', tag === 'ol');
        if (list.trim() !== '') out.push(`${list.trimEnd()}\n\n`);
        return;
      }
      case 'blockquote': {
        const inner: string[] = [];
        for (const child of node.children) this.renderBlock($, child, baseUrl, inner);
        const text = inner.join('').replace(/\n{3,}/g, '\n\n').trim();
        if (text !== '') {
          out.push(
            text
              .split('\n')
              .map((line) => (line === '' ? '>' : `> ${line}`))
              .join('\n') + '\n\n',
          );
        }
        return;
      }
      case 'pre': {
        const raw = $(node).text().replace(/\s+$/, '');
        if (raw !== '') out.push('```\n' + raw + '\n```\n\n');
        return;
      }
      case 'hr':
        out.push('---\n\n');
        return;
      case 'br':
        out.push('\n');
        return;
      default: {
        if (INLINE_TAGS.has(tag)) {
          const content = this.renderInline($, [node], baseUrl).trim();
          if (content !== '') out.push(`${content}\n\n`);
          return;
        }
        for (const child of node.children) this.renderBlock($, child, baseUrl, out);
      }
    }
  }

  private renderList(
    $: CheerioAPI,
    list: Element,
    baseUrl: string,
    indent: string,
    ordered: boolean,
  ): string {
    const lines: string[] = [];
    let index = 1;
    for (const child of list.children) {
      if (!isElementNode(child) || child.tagName.toLowerCase() !== 'li') continue;
      const inlineNodes: AnyNode[] = [];
      const nestedLists: Element[] = [];
      for (const liChild of child.children) {
        if (isElementNode(liChild)) {
          const liTag = liChild.tagName.toLowerCase();
          if (liTag === 'ul' || liTag === 'ol') {
            nestedLists.push(liChild);
            continue;
          }
        }
        inlineNodes.push(liChild);
      }
      const content = this.renderInline($, inlineNodes, baseUrl).replace(/\s+/g, ' ').trim();
      const marker = ordered ? `${index}.` : '-';
      lines.push(`${indent}${marker} ${content}`.trimEnd());
      for (const nested of nestedLists) {
        const nestedText = this.renderList(
          $,
          nested,
          baseUrl,
          `${indent}  `,
          nested.tagName.toLowerCase() === 'ol',
        );
        if (nestedText.trim() !== '') lines.push(nestedText.trimEnd());
      }
      index += 1;
    }
    return lines.join('\n');
  }

  private renderInline($: CheerioAPI, nodes: AnyNode[], baseUrl: string): string {
    let out = '';
    for (const node of nodes) {
      if (isTextNode(node)) {
        out += node.data.replace(/\s+/g, ' ');
        continue;
      }
      if (!isElementNode(node)) continue;

      const tag = node.tagName.toLowerCase();
      const inner = this.renderInline($, node.children, baseUrl);

      switch (tag) {
        case 'a': {
          const href = node.attribs['href']?.trim();
          const label = inner.trim();
          if (href === undefined || href === '' || href.toLowerCase().startsWith('javascript:')) {
            out += label;
          } else {
            const target = resolveUrl(href, baseUrl) ?? href;
            out += label === '' ? target : `[${label}](${target})`;
          }
          break;
        }
        case 'strong':
        case 'b':
          if (inner.trim() !== '') out += `**${inner.trim()}**`;
          break;
        case 'em':
        case 'i':
          if (inner.trim() !== '') out += `*${inner.trim()}*`;
          break;
        case 'code':
          if (inner.trim() !== '') out += `\`${inner.trim()}\``;
          break;
        case 'img': {
          const src = node.attribs['src']?.trim();
          const alt = (node.attribs['alt'] ?? '').trim();
          if (src !== undefined && src !== '') {
            const target = resolveUrl(src, baseUrl) ?? src;
            out += `![${alt}](${target})`;
          }
          break;
        }
        case 'br':
          out += '  \n';
          break;
        default:
          out += inner;
      }
    }
    return out;
  }
}
