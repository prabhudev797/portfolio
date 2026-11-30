(() => {
  const walk = document.querySelector('.walk');
  const stops = [...walk.querySelectorAll('.stop')];
  const road = walk.querySelector('.road');
  const base = road.querySelector('.road-base');
  const done = road.querySelector('.road-done');
  const dash = road.querySelector('.road-dash');
  const me = road.querySelector('.road-me');
  const still = matchMedia('(prefers-reduced-motion: reduce)');
  const narrow = matchMedia('(max-width: 860px)');
  const spins = [...document.querySelectorAll('.spin')];
  let length = 0;
  let table = []; // [y, distance along the road], to find the point level with the reader

  function build() {
    const w = walk.getBoundingClientRect();
    const box = (el) => {
      const r = el.getBoundingClientRect();
      return { x: r.left - w.left + r.width / 2, top: r.top - w.top, bottom: r.bottom - w.top };
    };
    let d;
    if (narrow.matches) {
      d = `M14 0V${w.height - 96}`;
    } else {
      // Down behind each picture, and across only in the empty space between two stops.
      const arts = stops.map((s) => ({ art: box(s.querySelector('.stop-art')), all: box(s) }));
      d = `M${arts[0].art.x} -40`;
      arts.forEach((here, i) => {
        const art = here.art;
        const all = here.all;
        const next = arts[i + 1];
        if (!next) { d += `V${art.bottom + 60}`; return; }
        const from = all.bottom + 10;
        const to = next.all.top - 10;
        const mid = (from + to) / 2;
        d += `V${from}C${art.x} ${mid + 30} ${next.art.x} ${mid - 30} ${next.art.x} ${to}`;
      });
    }
    for (const p of [base, done, dash]) p.setAttribute('d', d);
    length = base.getTotalLength();
    done.style.strokeDasharray = `${length} ${length}`;
    table = [];
    for (let s = 0; s <= length; s += 8) table.push([base.getPointAtLength(s).y, s]);
    draw();
  }

  function draw() {
    if (!table.length) return;
    const y = innerHeight * 0.6 - walk.getBoundingClientRect().top;
    let lo = 0;
    let hi = table.length - 1;
    while (lo < hi) { const m = (lo + hi) >> 1; if (table[m][0] < y) lo = m + 1; else hi = m; }
    const s = y >= table[table.length - 1][0] ? length : table[lo][1];
    const p = base.getPointAtLength(s);
    done.style.strokeDashoffset = length - s;
    me.setAttribute('cx', p.x);
    me.setAttribute('cy', p.y);
    if (!still.matches) for (const g of spins) g.style.transform = `rotate(${scrollY * g.dataset.spin}deg)`;
  }

  // The eyes follow the mouse. Without one, they look at the middle of the screen, so down as the page scrolls.
  const irises = [...document.querySelectorAll('.iris')];
  const parts = [['.iris', 2], ['.glint', -5], ['.turn-slow', 0.3]] // eyes behind the lenses, the shine on them, the whole portrait
    .flatMap(([q, k]) => [...document.querySelectorAll(q)].map((el) => [el, k]));
  const art = document.querySelector('.hello-art');
  const eye = { x: 0, y: 0, toX: 0, toY: 0 };
  let mouse = null;
  let looking = false;
  function look() {
    if (still.matches || !irises.length) return;
    const r = art.getBoundingClientRect();
    if (r.bottom < 0) return;
    const target = mouse || (scrollY > 8 ? { x: innerWidth / 2, y: innerHeight / 2 } : null);
    const dx = target ? target.x - (r.left + r.width * 0.53) : 0;
    const dy = target ? target.y - (r.top + r.height * 0.5) : 0;
    const far = Math.hypot(dx, dy) + r.width * 0.35;
    eye.toX = target ? (dx / far) * 8 : 0;
    eye.toY = target ? (dy / far) * 5 : 0;
    if (!looking) { looking = true; requestAnimationFrame(move); }
  }
  function move() {
    eye.x += (eye.toX - eye.x) * 0.16;
    eye.y += (eye.toY - eye.y) * 0.16;
    for (const [el, k] of parts) el.setAttribute('transform', `translate(${(eye.x * k).toFixed(2)} ${(eye.y * k).toFixed(2)})`);
    looking = Math.abs(eye.toX - eye.x) + Math.abs(eye.toY - eye.y) > 0.03;
    if (looking) requestAnimationFrame(move);
  }
  addEventListener('pointermove', (e) => {
    if (e.pointerType !== 'mouse') return;
    mouse = { x: e.clientX, y: e.clientY };
    look();
  }, { passive: true });
  document.documentElement.addEventListener('mouseleave', () => { mouse = null; look(); });

  let queued = false;
  addEventListener('scroll', () => {
    if (queued) return;
    queued = true;
    requestAnimationFrame(() => { queued = false; draw(); look(); });
  }, { passive: true });
  new ResizeObserver(build).observe(walk);

  const io = new IntersectionObserver((es) => {
    for (const e of es) if (e.isIntersecting) { e.target.classList.add('seen'); io.unobserve(e.target); }
  }, { threshold: 0.6 });
  for (const s of stops) io.observe(s.querySelector('.stop-art'));

  // Photo viewer. Without it, each photo is a plain link to the large file.
  const viewer = document.getElementById('viewer');
  if (viewer && viewer.showModal) {
    const shots = [...document.querySelectorAll('.shot')];
    const big = viewer.querySelector('img');
    const text = viewer.querySelector('p');
    let now = 0;
    const show = (i) => {
      now = (i + shots.length) % shots.length;
      const label = shots[now].querySelector('span');
      const place = label.querySelector('b').textContent;
      big.src = shots[now].href;
      big.alt = shots[now].querySelector('img').alt;
      text.textContent = `${place}, ${label.lastChild.textContent.trim()} (${now + 1} of ${shots.length})`;
    };
    shots.forEach((a, i) => a.addEventListener('click', (e) => {
      if (e.ctrlKey || e.metaKey || e.shiftKey || e.button) return;
      e.preventDefault();
      show(i);
      viewer.showModal();
    }));
    viewer.addEventListener('click', (e) => {
      const b = e.target.closest('button');
      if (b && b.dataset.go) show(now + Number(b.dataset.go));
      else if (b) viewer.close();
    });
    viewer.addEventListener('keydown', (e) => {
      if (e.key === 'ArrowLeft') show(now - 1);
      if (e.key === 'ArrowRight') show(now + 1);
    });
    let startX = null;
    viewer.addEventListener('touchstart', (e) => { startX = e.touches.length === 1 ? e.touches[0].clientX : null; }, { passive: true });
    viewer.addEventListener('touchend', (e) => {
      if (startX === null) return;
      const dx = e.changedTouches[0].clientX - startX;
      if (Math.abs(dx) > 50) show(now + (dx < 0 ? 1 : -1));
      startX = null;
    });
    viewer.addEventListener('close', () => { big.removeAttribute('src'); shots[now].focus(); });
  }
})();
