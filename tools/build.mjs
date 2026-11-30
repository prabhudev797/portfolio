// Builds the home page, the blog, the feed and the sitemap into the repo root,
// which is what the host publishes. Never touches ambeee/.
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { transform } from 'esbuild';
import { Marked } from 'marked';
import sharp from 'sharp';
import {
  AUTHOR, PER_PAGE, RESERVED, SITE, addHeadingIds, byNewest, chunk, esc, longDate,
  monthName, parsePost, readingMinutes, related, rssDate, slugify,
} from './lib.mjs';
import { card, page, pager, tagLinks, tagPath, url } from './templates.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const at = (...p) => path.join(ROOT, ...p);
const read = (p) => fs.readFileSync(at(p), 'utf8');
const MANIFEST = 'tools/generated.json';
const output = new Map();
const images = new Set(); // every blog image a published post uses
const sources = new Set(); // the source file of every published post
const emit = (file, text) => output.set(file, text);
const emitPage = (p, html) => emit(`${p.slice(1)}index.html`, html);

// ---- CSS and JS -----------------------------------------------------------
async function asset(src, out, loader) {
  const { code } = await transform(read(src), { loader, minify: true, target: ['es2020', 'safari14.1'] });
  emit(out, code);
  return createHash('sha256').update(code).digest('hex').slice(0, 10);
}
const assets = {
  site: await asset('src/site.css', 'styles.min.css', 'css'),
  blog: await asset('src/blog.css', 'blog/blog.css', 'css'),
  homeCss: await asset('src/home.css', 'home.min.css', 'css'),
  homeJs: await asset('src/home.js', 'home.min.js', 'js'),
  js: await asset('src/site.js', 'script.min.js', 'js'),
  search: await asset('src/search.js', 'blog/search.js', 'js'),
};

// ---- Taking things down ---------------------------------------------------
// The host keeps serving deleted files, so whatever is taken down gets overwritten.
const BLANK_MAX = 600; // bytes; a 1x1 image is smaller, a real photo never is
const isBlank = (f) => fs.statSync(at(f)).size <= BLANK_MAX;
const blank = (f) => sharp({ create: { width: 1, height: 1, channels: 3, background: '#808080' } })
  .toFormat({ '.webp': 'webp', '.png': 'png', '.gif': 'gif' }[path.extname(f).toLowerCase()] || 'jpeg').toBuffer();
const STUB = '---\nremoved: true\n---\nThis post was removed.\n';

// ---- Photos ---------------------------------------------------------------
// Originals live in content/blog/<slug>/photos/ and stay out of git. The published copies are
// resized WebP files; sharp leaves out EXIF data, so the GPS position of a photo is not published.
async function photo(slug, ref) {
  const ext = path.extname(ref);
  const name = slugify(path.basename(ref, ext));
  const dir = `blog/${slug}/img`;
  const original = at('content/blog', slug, ref);
  const files = { small: `${dir}/${name}-800.webp`, large: `${dir}/${name}-1600.webp`, og: `${dir}/${name}-og.jpg` };
  const stale = Object.values(files).some((f) => !fs.existsSync(at(f)) || isBlank(f))
    || (fs.existsSync(original) && fs.statSync(original).mtimeMs > fs.statSync(at(files.large)).mtimeMs);
  if (stale) {
    if (!fs.existsSync(original)) throw new Error(`${slug}: photo "${ref}" was not found`);
    fs.mkdirSync(at(dir), { recursive: true });
    try {
      const base = () => sharp(original).rotate();
      await base().resize({ width: 800, withoutEnlargement: true }).webp({ quality: 78 }).toFile(at(files.small));
      await base().resize({ width: 1600, withoutEnlargement: true }).webp({ quality: 80 }).toFile(at(files.large));
      await base().resize(1200, 630, { fit: 'cover', position: 'attention' }).flatten({ background: '#fff' })
        .jpeg({ quality: 82 }).toFile(at(files.og));
    } catch (e) {
      throw new Error(`${slug}: cannot read photo "${ref}" (use JPG, PNG or WebP; iPhone HEIC must be exported as JPG first): ${e.message}`);
    }
  }
  const s = await sharp(at(files.small)).metadata();
  const l = await sharp(at(files.large)).metadata();
  return { ...files, s, l };
}

async function photoHtml(slug, ref, alt, caption) {
  const p = await photo(slug, ref);
  return `<figure class="photo"><img src="/${p.small}" srcset="/${p.small} ${p.s.width}w, /${p.large} ${p.l.width}w" `
    + `sizes="(max-width: 800px) 92vw, 760px" width="${p.l.width}" height="${p.l.height}" alt="${esc(alt)}" loading="lazy" decoding="async">`
    + (caption ? `<figcaption>${esc(caption)}</figcaption>` : '') + '</figure>';
}

// ---- Posts ----------------------------------------------------------------
async function loadPost(slug) {
  if (RESERVED.has(slug) || slug !== slugify(slug)) throw new Error(`content/blog/${slug}: not a usable folder name`);
  const file = ['index.md', 'index.html'].map((f) => `content/blog/${slug}/${f}`).find((f) => fs.existsSync(at(f)));
  if (!file) throw new Error(`content/blog/${slug}: index.md is missing`);
  if (/^---\r?\nremoved: true\r?\n/.test(read(file))) return null; // stub of a deleted post
  const { data, body } = parsePost(read(file), file);
  if (data.draft === 'true') return null;

  let html = body.trim();
  if (file.endsWith('.md')) {
    const marked = new Marked({
      async: true,
      gfm: true,
      async walkTokens(t) {
        // A paragraph that only holds one photo becomes a <figure>.
        if (t.type === 'paragraph' && t.tokens?.length === 1 && t.tokens[0].type === 'image'
            && t.tokens[0].href.startsWith('photos/')) {
          const i = t.tokens[0];
          t.type = 'html';
          t.text = await photoHtml(slug, decodeURI(i.href), i.text, i.title);
        }
      },
    });
    html = await marked.parse(html);
    if (/(src|href)="photos\//.test(html)) throw new Error(`${file}: put each photo on its own line with an empty line around it`);
  }
  html = html.replace(/(src|href)="img\//g, `$1="/blog/${slug}/img/`);
  for (const [, src] of html.matchAll(/src="\/(blog\/[^"?]+)"/g)) {
    if (!fs.existsSync(at(decodeURI(src)))) throw new Error(`${file}: image /${src} does not exist`);
  }
  const { html: content, toc } = addHeadingIds(html);

  let cover = '';
  if (data.cover?.startsWith('photos/')) cover = `/${(await photo(slug, data.cover)).og}`;
  else if (data.cover) {
    cover = `/blog/${slug}/${data.cover}`;
    if (!fs.existsSync(at(cover.slice(1)))) throw new Error(`${file}: cover ${cover} does not exist`);
  }
  const used = [...html.matchAll(/(?:src|href)="\/(blog\/[^"?#]+\/img\/[^"?#]+)"/g), ...html.matchAll(/\/(blog\/[^\s"]+\/img\/\S+) \d+w/g)]
    .map((m) => decodeURI(m[1]));
  if (cover) used.push(cover.slice(1));
  // A photo on the page has an "og" copy as well.
  for (const f of used) if (f.endsWith('-1600.webp')) used.push(f.replace(/-1600\.webp$/, '-og.jpg'));
  for (const f of used) {
    if (!fs.existsSync(at(f))) continue;
    if (isBlank(f)) throw new Error(`${file}: ${f} was emptied when it was taken down. Restore it from git, or put the original back in photos/`);
    images.add(f);
  }
  sources.add(file);
  const tags = [];
  for (const t of data.tags || []) {
    if (!slugify(t)) throw new Error(`${file}: tag "${t}" has no letters or digits`);
    if (!tags.some((x) => slugify(x) === slugify(t))) tags.push(t);
  }
  return {
    slug, path: `/blog/${slug}/`, title: data.title, date: data.date, updated: data.updated || data.date,
    description: data.description, summary: data.summary || data.description, tags, cover,
    minutes: Number(data.readingTime) || readingMinutes(content), content, toc,
  };
}

const slugs = fs.readdirSync(at('content/blog'), { withFileTypes: true }).filter((d) => d.isDirectory()).map((d) => d.name);
const posts = (await Promise.all(slugs.map(loadPost))).filter(Boolean).sort(byNewest);
const newest = posts.map((p) => p.updated).sort().at(-1);

const tags = new Map(); // slug -> { name, posts }
for (const p of posts) {
  for (const t of p.tags) {
    const k = slugify(t);
    if (!tags.has(k)) tags.set(k, { name: t, posts: [] });
    tags.get(k).posts.push(p);
  }
}
const tagList = [...tags.values()].sort((a, b) => b.posts.length - a.posts.length || a.name.localeCompare(b.name));

posts.forEach((p, i) => {
  const newer = posts[i - 1];
  const older = posts[i + 1];
  const rel = related(p, posts);
  const toc = p.toc.length >= 3
    ? `<details class="toc"><summary>In this post</summary><ol>${p.toc.map((t) => `<li><a href="#${t.id}">${t.text}</a></li>`).join('')}</ol></details>` : '';
  emitPage(p.path, page({
    title: `${p.title} | ${AUTHOR}`, ogTitle: p.title, description: p.description, path: p.path, type: 'article',
    image: p.cover || undefined, blog: true,
    head: [
      `<meta property="article:published_time" content="${p.date}" />`,
      `<meta property="article:modified_time" content="${p.updated}" />`,
      ...p.tags.map((t) => `<meta property="article:tag" content="${esc(t)}" />`),
    ],
    jsonLd: {
      '@context': 'https://schema.org', '@type': 'BlogPosting', headline: p.title, description: p.description,
      datePublished: p.date, dateModified: p.updated, author: { '@type': 'Person', name: AUTHOR, url: `${SITE}/` },
      image: url(p.cover || '/assets/og-image.png'), mainEntityOfPage: url(p.path), keywords: p.tags.join(', '),
    },
    main: `<article class="post">
<a class="back" href="/blog/">← All posts</a>
<h1>${esc(p.title)}</h1>
<p class="meta">${AUTHOR} · <time datetime="${p.date}">${longDate(p.date)}</time> · ${p.minutes} min read${p.updated !== p.date ? ` · Updated ${longDate(p.updated)}` : ''}</p>
${toc}
${p.content}
<div class="post-end">
<div>${tagLinks(p.tags)}</div>
<button class="btn" type="button" id="sharePost" data-title="${esc(p.title)}">Share</button>
</div>
<nav class="post-nav" aria-label="More posts">
${older ? `<a rel="prev" href="${encodeURI(older.path)}"><span class="muted">← Older</span>${esc(older.title)}</a>` : '<span></span>'}
${newer ? `<a rel="next" href="${encodeURI(newer.path)}"><span class="muted">Newer →</span>${esc(newer.title)}</a>` : '<span></span>'}
</nav>
</article>
${rel.length ? `<section class="post-wide" aria-labelledby="rel"><h2 id="rel">Related posts</h2><div class="post-list">${rel.map((r) => card(r, 3)).join('\n')}</div></section>` : ''}`,
  }, assets));
});

// ---- Lists ----------------------------------------------------------------
const tagBar = `<div class="tag-bar">${tagList.slice(0, 12).map((t) => `<a class="tag" href="${encodeURI(tagPath(t.name))}">${esc(t.name)} <span class="muted">${t.posts.length}</span></a>`).join('')}`
  + '<a class="tag" href="/blog/tags/">All tags</a><a class="tag" href="/blog/archive/">Archive</a></div>';

function listPages(base, heading, intro, list, withSearch) {
  const pages = chunk(list, PER_PAGE);
  pages.forEach((items, i) => {
    const n = i + 1;
    const p = n === 1 ? base : `${base}page/${n}/`;
    emitPage(p, page({
      title: `${heading}${n > 1 ? ` (page ${n})` : ''} | ${AUTHOR}`, description: intro, path: p, blog: true, blogList: withSearch,
      main: `<section class="post-wide">
<h1>${esc(heading)}</h1>
<p class="muted">${esc(intro)}</p>
${withSearch ? `<form class="search" role="search" id="blogSearch"><label class="sr-only" for="q">Search posts</label><input class="field" id="q" type="search" placeholder="Search posts…" autocomplete="off" /></form>
<p class="muted" id="searchStatus" role="status"></p>
${tagBar}` : '<a class="back" href="/blog/">← All posts</a>'}
<div class="post-list" id="postList">${items.map((x) => card(x)).join('\n') || '<p>No posts yet.</p>'}</div>
${pager(base, n, pages.length)}
</section>`,
    }, assets));
  });
}
listPages('/blog/', 'Blog', 'Notes on the apps I build, and on life along the way.', posts, true);
for (const t of tagList) listPages(tagPath(t.name), t.name, `Posts tagged “${t.name}”.`, t.posts, false);

emitPage('/blog/tags/', page({
  title: `Tags | ${AUTHOR}`, description: 'All blog tags.', path: '/blog/tags/', blog: true,
  main: `<section class="post-wide"><a class="back" href="/blog/">← All posts</a><h1>Tags</h1><div class="tag-bar">${tagList
    .map((t) => `<a class="tag" href="${encodeURI(tagPath(t.name))}">${esc(t.name)} <span class="muted">${t.posts.length}</span></a>`).join('')}</div></section>`,
}, assets));

let archive = '';
let year = '';
let month = '';
for (const p of posts) {
  const y = p.date.slice(0, 4);
  const m = p.date.slice(0, 7);
  if (m !== month) {
    if (month) archive += '</ul>';
    if (y !== year) archive += `<h2 id="y${y}">${y}</h2>`;
    archive += `<h3>${monthName(p.date)}</h3><ul class="archive">`;
    year = y;
    month = m;
  }
  archive += `<li><time datetime="${p.date}">${Number(p.date.slice(8))}</time><a href="${encodeURI(p.path)}">${esc(p.title)}</a></li>`;
}
if (month) archive += '</ul>';
emitPage('/blog/archive/', page({
  title: `Archive | ${AUTHOR}`, description: 'Every blog post by date.', path: '/blog/archive/', blog: true,
  main: `<section class="post-wide"><a class="back" href="/blog/">← All posts</a><h1>Archive</h1>${archive}</section>`,
}, assets));

// ---- Search data, feed, sitemap, home, 404 --------------------------------
emit('blog/search.json', JSON.stringify(posts.map((p) => ({
  t: p.title, s: p.summary, g: p.tags, d: longDate(p.date), m: p.minutes, u: encodeURI(p.path), c: p.cover,
}))));

emit('blog/feed.xml', `<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom"><channel>
<title>${AUTHOR}: blog</title><link>${SITE}/blog/</link><description>Notes on the apps I build, and on life along the way.</description><language>en</language>
<atom:link href="${SITE}/blog/feed.xml" rel="self" type="application/rss+xml"/>
${posts.slice(0, 30).map((p) => `<item><title>${esc(p.title)}</title><link>${url(p.path)}</link><guid>${url(p.path)}</guid><pubDate>${rssDate(p.date)}</pubDate><description>${esc(p.description)}</description>${p.tags.map((t) => `<category>${esc(t)}</category>`).join('')}</item>`).join('\n')}
</channel></rss>
`);

const maps = [['/', newest], ['/blog/', newest], ['/blog/archive/', newest],
  ...tagList.map((t) => [tagPath(t.name), t.posts.map((p) => p.updated).sort().at(-1)]),
  ...posts.map((p) => [p.path, p.updated])];
emit('sitemap.xml', `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
${maps.map(([p, d]) => `  <url><loc>${url(p)}</loc>${d ? `<lastmod>${d}</lastmod>` : ''}</url>`).join('\n')}
</urlset>
`);

const home = read('src/home.html');
// Home page photos are tracked like blog photos, so a removed one is overwritten too.
for (const [, f] of home.matchAll(/"\/(photos\/[^"]+)"/g)) {
  if (!fs.existsSync(at(f)) || isBlank(f)) throw new Error(`src/home.html: ${f} is missing or was taken down`);
  images.add(f);
}
const latest = posts.length ? `<section id="latest" aria-labelledby="latest-title">
    <h2 id="latest-title">The story continues on the blog</h2>
    <div class="post-list three">${posts.slice(0, 3).map((p) => card(p, 3)).join('\n')}</div>
    <p><a class="btn" href="/blog/">All posts →</a></p>
</section>` : '';
emit('index.html', page({
  title: 'Prabhudev Desai | ERPNext & Frappe Developer, HRMS & Customization Specialist',
  ogTitle: 'Prabhudev Desai — ERPNext & Frappe Developer',
  description: 'Portfolio of Prabhudev Desai — Full Stack Developer specializing in ERPNext, Frappe, HRMS, and custom ERPNext solutions. Freelance developer delivering scalable ERPNext and Frappe customizations.',
  ogDescription: 'ERPNext & Frappe developer portfolio. Freelance HRMS and ERPNext customization solutions. Explore projects, resume, and contact info.',
  path: '/', blog: true, home: true,
  jsonLd: {
    '@context': 'https://schema.org', '@type': 'Person', name: AUTHOR, url: `${SITE}/`, jobTitle: 'Full Stack Developer',
    knowsAbout: ['ERPNext', 'Frappe', 'HRMS', 'ERPNext Customization', 'Java', 'Node.js', 'React'],
    address: { '@type': 'PostalAddress', addressLocality: 'Bengaluru', addressRegion: 'Karnataka', addressCountry: 'IN' },
    sameAs: ['https://www.linkedin.com/in/prabhudev797', 'https://github.com/prabhudev797', 'https://leetcode.com/u/prabhudev797/'],
  },
  main: home.replace('{{latestPosts}}', () => latest),
}, assets));

const notFound = page({
  title: `Page not found | ${AUTHOR}`, description: 'This page does not exist.', path: '/404.html', noindex: true,
  main: `<section class="not-found"><h1>Page not found</h1><p class="muted">The link may be old, or the page has moved.</p>
<p><a class="btn brand-btn" href="/">Home</a> <a class="btn" href="/blog/">Blog</a></p></section>`,
}, assets);
emit('404.html', notFound);
for (const p of ['/confess/', '/messages/']) emitPage(p, notFound);

// ---- Write ----------------------------------------------------------------
// Everything above must succeed before a generated page changes.
const old = fs.existsSync(at(MANIFEST)) ? JSON.parse(read(MANIFEST)) : {};
const now = { files: new Set(output.keys()), images, sources };
const retired = {};
for (const kind of ['files', 'images', 'sources']) {
  retired[kind] = [...new Set([...(old[kind] || []), ...(old.retired?.[kind] || [])])]
    .filter((f) => !now[kind].has(f)).sort();
}
const put = (file, data) => {
  fs.mkdirSync(path.dirname(at(file)), { recursive: true });
  fs.writeFileSync(at(file), data);
};
for (const [file, text] of output) put(file, text);
for (const file of retired.files) put(file, file.endsWith('.html') ? notFound : '');
for (const file of retired.images) if (!fs.existsSync(at(file)) || !isBlank(file)) put(file, await blank(file));
// A draft keeps its source; a deleted post gets a stub in its place.
for (const file of retired.sources) if (!fs.existsSync(at(file))) put(file, STUB);
put(MANIFEST, `${JSON.stringify({
  files: [...now.files].sort(), images: [...images].sort(), sources: [...sources].sort(), retired,
}, null, 1)}\n`);
const down = retired.files.length + retired.images.length + retired.sources.length;
console.log(`Built ${posts.length} post(s), ${tagList.length} tag(s), ${output.size} files. Taken down: ${down}.`);
