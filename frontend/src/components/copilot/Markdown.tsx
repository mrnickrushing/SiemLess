import React from 'react';
import { Link } from 'react-router-dom';

/**
 * A small, safe Markdown renderer for copilot answers. Model output is untrusted:
 * everything is rendered as React text nodes (no dangerouslySetInnerHTML), and
 * links are only rendered for in-app paths ("/alerts") and http(s) URLs.
 *
 * Supports: fenced code, headings, bullet/numbered lists, paragraphs,
 * **bold**, *italic*, `code` and [links](url).
 */

const LIST_ITEM = /^(\s*)([-*]|\d+\.)\s+(.*)$/;
const INLINE =/(`[^`]+`|\*\*[^*]+\*\*|\*[^*\s][^*]*\*|\[[^\]]+\]\([^)\s]+\))/g;

function safeHref(href: string): { internal: boolean; href: string } | null {
  if (/^\/(?!\/)[\w\-/?=&%.#:+]*$/.test(href)) return { internal: true, href };
  if (/^https?:\/\//i.test(href)) return { internal: false, href };
  return null;
}

function inline(text: string, keyBase: string): React.ReactNode[] {
  const out: React.ReactNode[] = [];
  let last = 0;
  let i = 0;
  for (const m of text.matchAll(INLINE)) {
    const tok = m[0];
    const at = m.index ?? 0;
    if (at > last) out.push(text.slice(last, at));
    const key = `${keyBase}-${i++}`;
    if (tok.startsWith('`')) {
      out.push(<code key={key} className="px-1 py-0.5 rounded-sm bg-cyber-bg border border-cyber-border/60 font-mono text-[0.85em] text-cyber-accent">{tok.slice(1, -1)}</code>);
    } else if (tok.startsWith('**')) {
      out.push(<strong key={key} className="font-semibold text-cyber-text">{tok.slice(2, -2)}</strong>);
    } else if (tok.startsWith('[')) {
      const lm = /^\[([^\]]+)\]\(([^)\s]+)\)$/.exec(tok);
      const target = lm ? safeHref(lm[2]) : null;
      if (lm && target?.internal) {
        out.push(<Link key={key} to={target.href} className="text-cyber-accent underline underline-offset-2">{lm[1]}</Link>);
      } else if (lm && target) {
        out.push(<a key={key} href={target.href} target="_blank" rel="noopener noreferrer nofollow" className="text-cyber-accent underline underline-offset-2">{lm[1]}</a>);
      } else {
        out.push(lm ? lm[1] : tok);
      }
    } else {
      out.push(<em key={key}>{tok.slice(1, -1)}</em>);
    }
    last = at + tok.length;
  }
  if (last < text.length) out.push(text.slice(last));
  return out;
}

export const Markdown: React.FC<{ text: string; onCopyCode?: (code: string) => void }> = ({ text, onCopyCode }) => {
  const lines = text.replace(/\r\n/g, '\n').split('\n');
  const blocks: React.ReactNode[] = [];
  let i = 0;
  let k = 0;
  while (i < lines.length) {
    const line = lines[i];
    const fence = /^```(\w*)\s*$/.exec(line.trim());
    if (fence) {
      const code: string[] = [];
      i++;
      while (i < lines.length && !/^```\s*$/.test(lines[i].trim())) code.push(lines[i++]);
      i++; // closing fence (or end while still streaming)
      const body = code.join('\n');
      blocks.push(
        <div key={k++} className="relative group my-2">
          <pre className="bg-cyber-bg border border-cyber-border rounded-md p-2.5 overflow-x-auto text-xs font-mono text-cyber-text whitespace-pre">{body}</pre>
          {onCopyCode && (
            <button type="button" onClick={() => onCopyCode(body)}
              className="absolute top-1.5 right-1.5 text-[10px] px-1.5 py-0.5 rounded-sm bg-cyber-card border border-cyber-border text-cyber-muted opacity-0 group-hover:opacity-100 hover:text-cyber-text">
              Copy
            </button>
          )}
        </div>,
      );
      continue;
    }
    const h = /^(#{1,4})\s+(.*)$/.exec(line);
    if (h) {
      blocks.push(<p key={k++} className="font-semibold text-cyber-text mt-3 mb-1">{inline(h[2], `h${k}`)}</p>);
      i++;
      continue;
    }
    if (LIST_ITEM.test(line)) {
      // A list block: items keep their own marker and indent (so nested bullets
      // under a numbered step render as nested), and indented lines that are not
      // items continue the previous item.
      const items: { indent: number; marker: string; text: string }[] = [];
      while (i < lines.length) {
        const m = LIST_ITEM.exec(lines[i]);
        if (m) {
          items.push({ indent: m[1].length, marker: /\d/.test(m[2]) ? m[2] : '•', text: m[3] });
        } else if (/^\s+\S/.test(lines[i]) && items.length) {
          items[items.length - 1].text += ' ' + lines[i].trim();
        } else {
          break;
        }
        i++;
      }
      const base = Math.min(...items.map((it) => it.indent));
      blocks.push(
        <div key={k++} className="my-1.5 space-y-0.5">
          {items.map((it, j) => (
            <div key={j} className="flex gap-1.5" style={{ paddingLeft: `${Math.min(3, Math.floor((it.indent - base) / 2)) * 1}rem` }}>
              <span className="text-cyber-muted shrink-0 min-w-4 text-right">{it.marker}</span>
              <span className="min-w-0">{inline(it.text, `l${k}-${j}`)}</span>
            </div>
          ))}
        </div>,
      );
      continue;
    }
    if (!line.trim()) { i++; continue; }
    const para: string[] = [lines[i++]];
    while (i < lines.length && lines[i].trim() && !/^(```|#{1,4}\s|\s*([-*]|\d+\.)\s+)/.test(lines[i])) para.push(lines[i++]);
    blocks.push(<p key={k++} className="my-1.5 leading-relaxed">{inline(para.join(' '), `p${k}`)}</p>);
  }
  return <div className="text-sm text-cyber-text/90 wrap-break-word">{blocks}</div>;
};

export default Markdown;
