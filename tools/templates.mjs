import { AUTHOR, SITE, esc, jsonForScript, longDate, slugify } from './lib.mjs';

export const GA_ID = 'G-H59H2XR64Z';
export const url = (path) => SITE + encodeURI(path);
export const tagPath = (t) => `/blog/tags/${slugify(t)}/`;

// Runs before the first paint, so the page never flashes the wrong theme.
const THEME = `(function(){var s=null;try{s=localStorage.getItem('theme')}catch(e){}`
  + `if(s?s==='light':matchMedia('(prefers-color-scheme: light)').matches)document.documentElement.classList.add('light')})();`;

const RESUME = 'https://drive.google.com/uc?export=download&amp;id=1e-A015jrVGNRT_KDL4ceqRzWcbwyg6oz';

const header = () => `<a class="skip" href="#main">Skip to content</a>
    <header>
        <div class="container nav">
            <a class="brand" href="/" aria-label="Home">
                <span class="logo" aria-hidden="true">PD</span>
                <span>Portfolio</span>
            </a>
            <div class="nav-tools">
                <button class="btn icon-btn" id="themeBtn" type="button" aria-label="Toggle theme">🌙</button>
                <button class="icon-btn nav-toggle" type="button" aria-label="Menu" aria-expanded="false" aria-controls="menu">☰</button>
            </div>
            <nav class="links" id="menu" aria-label="Primary">
                <a class="ghost" href="/#experience">Experience</a>
                <a class="ghost" href="/#projects">Projects</a>
                <a class="ghost" href="/blog/">Blog</a>
                <a class="ghost" href="/#skills">Skills</a>
                <a class="ghost" href="/#education">Education</a>
                <a class="ghost" href="/#contact">Contact</a>
                <a class="btn brand-btn" href="${RESUME}" data-event="resume_download" data-category="Resume" data-label="Portfolio Website">Download Résumé</a>
            </nav>
        </div>
    </header>`;

const footer = () => `<footer>
        <div class="container">
            <div class="footer-row">
                <div>© <span id="yr"></span> Prabhudev A Desai</div>
                <div id="footerLine" class="muted"></div>
                <div class="footer-links">
                    <a href="/blog/">Blog</a>
                    <a href="/blog/feed.xml">RSS</a>
                    <button type="button" class="link-btn" id="cookieSettings">Cookie settings</button>
                </div>
            </div>
        </div>
    </footer>

    <button id="goTopBtn" type="button" aria-label="Go to top" hidden>
        <svg viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="m8 13 4-4 4 4"/></svg>
    </button>
    <div id="toasts" role="status" aria-live="polite"></div>
    <div id="consent" class="consent" role="region" aria-label="Cookie choice" hidden>
        <p>May I use Google Analytics cookies to see which pages are read?</p>
        <div><button class="btn" type="button" data-consent="no">No thanks</button>
        <button class="btn brand-btn" type="button" data-consent="yes">Allow</button></div>
    </div>`;

export function page(o, assets) {
  const image = url(o.image || '/assets/og-image.png');
  const head = [
    `<title>${esc(o.title)}</title>`,
    `<meta name="description" content="${esc(o.description)}" />`,
    `<meta name="author" content="${AUTHOR}" />`,
    o.noindex ? '<meta name="robots" content="noindex" />' : `<link rel="canonical" href="${url(o.path)}" />`,
    `<meta property="og:type" content="${o.type || 'website'}" />`,
    `<meta property="og:site_name" content="${AUTHOR}" />`,
    `<meta property="og:title" content="${esc(o.ogTitle || o.title)}" />`,
    `<meta property="og:description" content="${esc(o.ogDescription || o.description)}" />`,
    `<meta property="og:url" content="${url(o.path)}" />`,
    `<meta property="og:image" content="${image}" />`,
    '<meta name="twitter:card" content="summary_large_image" />',
    ...(o.head || []),
    '<link rel="icon" href="/favicon.ico" sizes="any" />',
    '<link rel="icon" type="image/png" sizes="32x32" href="/assets/favicon-32x32.png" />',
    '<link rel="icon" type="image/png" sizes="16x16" href="/assets/favicon-16x16.png" />',
    '<link rel="apple-touch-icon" sizes="180x180" href="/assets/apple-touch-icon.png" />',
    '<link rel="manifest" href="/assets/site.webmanifest" />',
    `<link rel="alternate" type="application/rss+xml" title="${AUTHOR}: blog" href="/blog/feed.xml" />`,
    '<link rel="preconnect" href="https://fonts.googleapis.com" />',
    '<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />',
    '<link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700;800&amp;display=swap" rel="stylesheet" />',
    `<link rel="stylesheet" href="/styles.min.css?v=${assets.site}" />`,
    o.blog && `<link rel="stylesheet" href="/blog/blog.css?v=${assets.blog}" />`,
    '<meta name="color-scheme" content="dark light" />',
    `<script>${THEME}</script>`,
    o.jsonLd && `<script type="application/ld+json">${jsonForScript(o.jsonLd)}</script>`,
  ].filter(Boolean).map((l) => `    ${l}`).join('\n');

  return `<!DOCTYPE html>
<!-- Generated by tools/build.mjs. Edit the files in src/ or content/ instead. -->
<html lang="en">

<head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
${head}
</head>

<body>
    ${header()}

    <main id="main" class="container">
${o.main}
    </main>

    ${footer()}

    <script src="/script.min.js?v=${assets.js}" data-ga="${GA_ID}" defer></script>
${o.blogList ? `    <script src="/blog/search.js?v=${assets.search}" defer></script>\n` : ''}</body>

</html>
`;
}

export const tagLinks = (tags) => tags.map((t) => `<a class="tag" href="${encodeURI(tagPath(t))}">${esc(t)}</a>`).join('');

export function card(p, level = 2) {
  const img = p.cover
    ? `<img src="${esc(p.cover)}" alt="" width="1200" height="630" loading="lazy" decoding="async" />` : '';
  return `<article class="post-card${p.cover ? '' : ' no-cover'}">
    ${img}
    <div>
        <h${level}><a href="${encodeURI(p.path)}">${esc(p.title)}</a></h${level}>
        <p class="meta"><time datetime="${p.date}">${longDate(p.date)}</time> · ${p.minutes} min read</p>
        <p>${esc(p.summary)}</p>
    </div>
</article>`;
}

export function pager(base, n, total) {
  if (total < 2) return '';
  const href = (i) => encodeURI(i === 1 ? base : `${base}page/${i}/`);
  return `<nav class="pager" aria-label="Pages">
    ${n > 1 ? `<a class="btn" rel="prev" href="${href(n - 1)}">← Newer</a>` : '<span></span>'}
    <span class="muted">Page ${n} of ${total}</span>
    ${n < total ? `<a class="btn" rel="next" href="${href(n + 1)}">Older →</a>` : '<span></span>'}
</nav>`;
}
