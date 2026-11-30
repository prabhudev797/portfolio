// npm run new -- "My title"          starts a post in content/blog/
// npm run new -- --private "My title" starts it in content/drafts/, which git ignores
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { RESERVED, slugify } from './lib.mjs';

const args = process.argv.slice(2);
const priv = args.includes('--private');
const title = args.filter((a) => a !== '--private').join(' ').trim();
const slug = slugify(title);
if (!slug || RESERVED.has(slug)) {
  console.error('Give the post a title: npm run new -- "My title"');
  process.exit(1);
}
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const dir = path.join(root, 'content', priv ? 'drafts' : 'blog', slug);
if (fs.existsSync(dir)) { console.error(`${dir} already exists`); process.exit(1); }
const now = new Date();
const date = [now.getFullYear(), now.getMonth() + 1, now.getDate()].map((n) => String(n).padStart(2, '0')).join('-');
fs.mkdirSync(path.join(dir, 'photos'), { recursive: true });
fs.writeFileSync(path.join(dir, 'index.md'), `---
title: ${JSON.stringify(title)}
date: ${date}
description: "One sentence for Google, link previews and the post list."
tags: [Life]
draft: true
---

Write here.
`);
console.log(`Created ${path.relative(root, dir)}/index.md`);
