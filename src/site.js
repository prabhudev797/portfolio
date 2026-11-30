(() => {
  const $ = (s) => document.querySelector(s);
  const root = document.documentElement;
  const store = {
    get(k) { try { return localStorage.getItem(k); } catch { return null; } },
    set(k, v) { try { localStorage.setItem(k, v); } catch { /* private window */ } },
  };
  const gaId = document.currentScript.dataset.ga;

  // Theme: follow the system until the visitor picks one.
  const themeBtn = $('#themeBtn');
  const system = matchMedia('(prefers-color-scheme: light)');
  const setTheme = (light) => {
    root.classList.toggle('light', light);
    themeBtn.textContent = light ? '🌞' : '🌙';
  };
  const saved = store.get('theme');
  setTheme(saved ? saved === 'light' : system.matches);
  themeBtn.addEventListener('click', () => {
    const light = !root.classList.contains('light');
    setTheme(light);
    store.set('theme', light ? 'light' : 'dark');
  });
  system.addEventListener?.('change', (e) => { if (!store.get('theme')) setTheme(e.matches); });

  // Mobile menu
  const nav = $('.nav');
  const toggle = $('.nav-toggle');
  const openMenu = (open) => {
    nav.classList.toggle('open', open);
    toggle.setAttribute('aria-expanded', String(open));
  };
  toggle.addEventListener('click', () => openMenu(!nav.classList.contains('open')));
  $('#menu').addEventListener('click', (e) => { if (e.target.closest('a')) openMenu(false); });
  document.addEventListener('click', (e) => { if (!nav.contains(e.target)) openMenu(false); });
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && nav.classList.contains('open')) { openMenu(false); toggle.focus(); }
  });

  // Messages
  function toast(msg) {
    const t = document.createElement('div');
    t.className = 'toast';
    t.textContent = msg;
    $('#toasts').append(t);
    setTimeout(() => t.classList.add('hide'), 2600);
    setTimeout(() => t.remove(), 3100);
  }
  async function copy(text, done) {
    try { await navigator.clipboard.writeText(text); toast(done); } catch { toast('Copy failed. You can copy it by hand.'); }
  }
  const email = $('#emailLink');
  $('#copyEmail')?.addEventListener('click', () => copy(email.textContent.trim(), 'Email copied'));
  $('#sharePost')?.addEventListener('click', async (e) => {
    const url = location.origin + location.pathname;
    if (navigator.share) {
      try { await navigator.share({ title: e.currentTarget.dataset.title, url }); } catch { /* closed */ }
    } else copy(url, 'Link copied');
  });

  // Contact form
  const form = $('#contactForm');
  form?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const note = $('#formNote');
    const btn = form.querySelector('[type=submit]');
    btn.disabled = true;
    note.textContent = 'Sending…';
    try {
      const res = await fetch('https://formspree.io/f/mjkejbvd', {
        method: 'POST', body: new FormData(form), headers: { Accept: 'application/json' },
      });
      if (res.ok) form.reset();
      note.textContent = res.ok ? '✅ Message sent. Thank you!' : '❌ Something went wrong. Please try again or email me.';
    } catch {
      note.textContent = '⚠️ Network error. Please try again later.';
    }
    btn.disabled = false;
  });

  // Footer
  $('#yr').textContent = new Date().getFullYear();
  const lines = [
    '💼 Crafted with expertise in ERPNext, Frappe, and scalable software solutions.',
    '🚀 Building efficient, scalable, and impactful software solutions for the real world.',
    '🛠️ Turning ideas into reliable and maintainable software every day.',
    '✨ Delivering custom ERPNext and Frappe solutions with precision and care.',
    '💡 Engineering software that bridges vision and reality.',
  ];
  $('#footerLine').textContent = lines[Math.floor(Math.random() * lines.length)];

  // Go to top
  const top = $('#goTopBtn');
  const onScroll = () => { top.hidden = scrollY <= 400; };
  addEventListener('scroll', onScroll, { passive: true });
  onScroll();
  top.addEventListener('click', () => scrollTo({ top: 0 })); // smooth unless reduced motion (CSS)

  // Analytics loads only after the visitor allows it.
  const banner = $('#consent');
  function startAnalytics() {
    if (window.gtag) return;
    window.dataLayer = window.dataLayer || [];
    window.gtag = function gtag() { window.dataLayer.push(arguments); };
    window.gtag('js', new Date());
    window.gtag('config', gaId);
    const s = document.createElement('script');
    s.async = true;
    s.src = `https://www.googletagmanager.com/gtag/js?id=${gaId}`;
    document.head.append(s);
  }
  const choice = store.get('analytics');
  if (choice === 'yes') startAnalytics();
  banner.hidden = choice === 'yes' || choice === 'no';
  banner.addEventListener('click', (e) => {
    const pick = e.target.dataset.consent;
    if (!pick) return;
    store.set('analytics', pick);
    banner.hidden = true;
    window[`ga-disable-${gaId}`] = pick === 'no';
    if (pick === 'yes') startAnalytics();
    else {
      for (const c of document.cookie.split(';')) {
        const name = c.split('=')[0].trim();
        if (!name.startsWith('_ga')) continue;
        for (const d of ['', `;domain=.${location.hostname}`]) document.cookie = `${name}=;max-age=0;path=/${d}`;
      }
    }
  });
  $('#cookieSettings').addEventListener('click', () => { banner.hidden = false; banner.querySelector('button').focus(); });
  document.addEventListener('click', (e) => {
    const el = e.target.closest('[data-event]');
    if (el && window.gtag) window.gtag('event', el.dataset.event, { event_category: el.dataset.category, event_label: el.dataset.label });
  });
})();
