// Search on /blog/. The data loads only when somebody starts to search.
(() => {
  const form = document.getElementById('blogSearch');
  if (!form) return;
  const input = form.q;
  const list = document.getElementById('postList');
  const status = document.getElementById('searchStatus');
  const pager = document.querySelector('.pager');
  const original = [...list.childNodes];
  let data;
  const load = () => (data ||= fetch('/blog/search.json').then((r) => {
    if (!r.ok) throw new Error(r.status);
    return r.json();
  }).catch((e) => { data = null; throw e; }));
  const el = (tag, cls, text) => {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text) n.textContent = text;
    return n;
  };
  function card(p) {
    const a = el('article', `post-card${p.c ? '' : ' no-cover'}`);
    if (p.c) a.append(Object.assign(new Image(1200, 630), { loading: 'lazy', src: p.c, alt: '' }));
    const box = el('div');
    const h = el('h2');
    const link = el('a', '', p.t);
    link.href = p.u;
    h.append(link);
    box.append(h, el('p', 'meta', `${p.d} · ${p.m} min read`), el('p', '', p.s));
    a.append(box);
    return a;
  }
  async function run() {
    const words = input.value.toLowerCase().split(/\s+/).filter(Boolean);
    if (pager) pager.hidden = words.length > 0;
    if (!words.length) { list.replaceChildren(...original); status.textContent = ''; return; }
    const asked = input.value;
    try {
      const posts = await load();
      if (asked !== input.value) return; // a newer search is running
      const hits = posts.filter((p) => {
        const text = `${p.t} ${p.s} ${p.g.join(' ')} ${p.d}`.toLowerCase();
        return words.every((w) => text.includes(w));
      });
      status.textContent = `${hits.length} post${hits.length === 1 ? '' : 's'} found${hits.length > 50 ? ', showing 50' : ''}`;
      list.replaceChildren(...hits.slice(0, 50).map(card));
    } catch { status.textContent = 'Search is not available right now.'; }
  }
  input.addEventListener('input', run);
  form.addEventListener('submit', (e) => { e.preventDefault(); run(); });
})();
