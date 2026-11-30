// Pure helpers used by the build. Covered by lib.test.mjs.
export const SITE = 'https://prabhudev797.in';
export const AUTHOR = 'Prabhudev Desai';
export const PER_PAGE = 12;
/** Folder names the generator uses under /blog/, so no post may take them. */
export const RESERVED = new Set(['page', 'tags', 'archive']);

const MONTHS = ['January', 'February', 'March', 'April', 'May', 'June', 'July',
  'August', 'September', 'October', 'November', 'December'];

export const esc = (s) => String(s).replace(/[&<>"']/g,
  (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

/** JSON that is safe inside a <script> element. */
export const jsonForScript = (v) => JSON.stringify(v).replace(/</g, '\\u003c');

/** Keeps letters of every script (and their vowel signs), so Hindi or Kannada tags work too. */
export const slugify = (s) => s.normalize('NFC').toLowerCase()
  .replace(/[^\p{L}\p{M}\p{N}]+/gu, '-').replace(/^-+|-+$/g, '');

export const isDate = (s) => {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(s || '')) return false;
  const d = new Date(`${s}T00:00:00Z`);
  return !Number.isNaN(d.getTime()) && d.toISOString().startsWith(s);
};

export const longDate = (s) => {
  const [y, m, d] = s.split('-').map(Number);
  return `${d} ${MONTHS[m - 1]} ${y}`;
};
export const monthName = (s) => MONTHS[Number(s.slice(5, 7)) - 1];
export const rssDate = (s) => new Date(`${s}T00:00:00Z`).toUTCString();

const unquote = (v) => {
  if (/^".*"$/.test(v)) return JSON.parse(v);
  if (/^'.*'$/.test(v)) return v.slice(1, -1).replace(/''/g, "'");
  return v;
};

/** Reads the small "key: value" header between two --- lines. Lists look like [a, b]. */
export function parsePost(text, file) {
  const m = /^---\r?\n([\s\S]*?)\r?\n---\r?\n?([\s\S]*)$/.exec(text.replace(/^﻿/, ''));
  if (!m) throw new Error(`${file}: the post must start with a --- header`);
  const data = {};
  for (const line of m[1].split(/\r?\n/)) {
    if (!line.trim() || line.startsWith('#')) continue;
    const kv = /^([A-Za-z]+):\s*(.*)$/.exec(line);
    if (!kv) throw new Error(`${file}: cannot read header line "${line}"`);
    const v = kv[2].trim();
    data[kv[1]] = v.startsWith('[') && v.endsWith(']')
      ? v.slice(1, -1).split(',').map((x) => unquote(x.trim())).filter(Boolean)
      : unquote(v);
  }
  for (const k of ['title', 'date', 'description']) {
    if (!data[k]) throw new Error(`${file}: "${k}" is missing in the header`);
  }
  for (const k of ['date', 'updated']) {
    if (data[k] && !isDate(data[k])) throw new Error(`${file}: "${k}" must be a real date like 2026-11-30`);
  }
  if (data.tags && !Array.isArray(data.tags)) throw new Error(`${file}: write tags like [Life, Travel]`);
  return { data, body: m[2] };
}

export const readingMinutes = (html) =>
  Math.max(1, Math.round(html.replace(/<[^>]+>/g, ' ').split(/\s+/).filter(Boolean).length / 200));

export const byNewest = (a, b) => (a.date < b.date ? 1 : a.date > b.date ? -1 : a.slug.localeCompare(b.slug));

export const chunk = (list, n) =>
  Array.from({ length: Math.max(1, Math.ceil(list.length / n)) }, (_, i) => list.slice(i * n, i * n + n));

/** Other posts that share the most tags, newest first among equals. */
export function related(post, posts, n = 3) {
  const mine = new Set(post.tags.map(slugify));
  return posts
    .filter((p) => p.slug !== post.slug)
    .map((p) => ({ p, score: p.tags.filter((t) => mine.has(slugify(t))).length }))
    .filter((x) => x.score > 0)
    .sort((a, b) => b.score - a.score || byNewest(a.p, b.p))
    .slice(0, n).map((x) => x.p);
}

/** Adds ids to h2/h3 and returns the h2 list for the table of contents. */
export function addHeadingIds(html) {
  const used = new Map();
  const toc = [];
  const out = html.replace(/<h([23])>([\s\S]*?)<\/h\1>/g, (_, level, inner) => {
    const text = inner.replace(/<[^>]+>/g, '');
    const base = slugify(text.replace(/&[a-z#0-9]+;/g, ' ')) || 'section';
    const n = used.get(base) || 0;
    used.set(base, n + 1);
    const id = n ? `${base}-${n + 1}` : base;
    if (level === '2') toc.push({ id, text });
    return `<h${level} id="${id}">${inner}</h${level}>`;
  });
  return { html: out, toc };
}
