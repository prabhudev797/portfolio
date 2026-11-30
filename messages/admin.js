(() => {
    const $ = id => document.getElementById(id);
    const read = (s, k) => { try { return s.getItem(k) || ''; } catch { return ''; } };

    // The key lives only in this tab. Older versions also kept it in localStorage, so remove that copy.
    try { localStorage.removeItem('admin_key'); } catch { /* storage blocked */ }
    let adminKey = read(sessionStorage, 'admin_key');
    let apiBaseUrl = read(localStorage, 'api_base_url') || window.CONFESS_API;
    let loadedMessages = [];
    let session = 0; // goes up on lock and on each load, so a late reply is ignored
    let toastTimer;

    const overlay = $('authOverlay');
    const wrapper = document.querySelector('.wrapper');
    const container = $('messagesContainer');
    const searchInput = $('searchInput');
    const authError = $('authError');
    const authBtn = $('authBtn');

    function el(tag, className, ...children) {
        const n = document.createElement(tag);
        if (className) n.className = className;
        n.append(...children.filter(c => c !== null));
        return n;
    }
    const icon = cls => el('i', cls);

    function showOverlay(show) {
        overlay.style.opacity = show ? '1' : '0';
        overlay.style.visibility = show ? 'visible' : 'hidden';
        wrapper.inert = show;
    }

    function showError(msg) {
        authError.textContent = msg;
        authError.style.display = msg ? 'block' : 'none';
    }

    function showToast(msg) {
        clearTimeout(toastTimer);
        $('toastText').textContent = msg;
        $('toast').classList.add('show');
        toastTimer = setTimeout(() => $('toast').classList.remove('show'), 3000);
    }

    function lock() {
        session++;
        adminKey = '';
        loadedMessages = [];
        try { sessionStorage.removeItem('admin_key'); } catch { /* storage blocked */ }
        $('adminKeyInput').value = '';
        searchInput.value = '';
        for (const id of ['statTotal', 'statToday']) $(id).textContent = '0';
        $('statLatest').textContent = 'Never';
        container.replaceChildren(emptyState('fa-solid fa-lock', 'Vault locked', ''));
        showOverlay(true);
    }

    // Returns '' when it worked, otherwise the reason it did not.
    async function fetchMessages() {
        const mine = ++session;
        const ctrl = new AbortController();
        const timer = setTimeout(() => ctrl.abort(), 15000);
        try {
            const res = await fetch(`${apiBaseUrl}/messages`, { headers: { 'x-admin-key': adminKey }, signal: ctrl.signal });
            if (mine !== session) return 'Cancelled';
            if (res.status === 401 || res.status === 403) {
                lock();
                return 'Invalid key! Access denied.';
            }
            if (!res.ok) return `The server answered with error ${res.status}.`;
            const data = await res.json();
            if (mine !== session) return 'Cancelled';
            if (!Array.isArray(data)) return 'The server sent an unexpected reply.';
            loadedMessages = data.filter(m => m && typeof m === 'object').sort((a, b) => timeOf(b) - timeOf(a));
            showOverlay(false);
            updateStats();
            renderMessages();
            return '';
        } catch (err) {
            console.error(err);
            return 'Could not reach the server. Check the Server API address.';
        } finally {
            clearTimeout(timer);
        }
    }

    const timeOf = m => { const t = new Date(m.time).getTime(); return m.time && !Number.isNaN(t) ? t : 0; };
    const textOf = m => String(m.message || m.text || 'Empty message');

    function updateStats() {
        $('statTotal').textContent = loadedMessages.length;
        const today = new Date().toDateString(); // the viewer's own day, not the UTC day
        $('statToday').textContent = loadedMessages.filter(m => timeOf(m) && new Date(timeOf(m)).toDateString() === today).length;
        const latest = loadedMessages[0] && timeOf(loadedMessages[0]);
        $('statLatest').textContent = latest ? relativeTime(latest) : 'None yet';
    }

    function emptyState(iconClass, title, text) {
        return el('div', 'empty-state', icon(iconClass), el('h3', '', title), text ? el('p', '', text) : null);
    }

    // Built with DOM nodes only. Message text is never parsed as HTML.
    function messageCard(m, number) {
        const text = textOf(m);
        const time = timeOf(m)
            ? new Date(timeOf(m)).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'medium' }) : 'Unknown Time';
        const id = m.id ? String(m.id).slice(0, 8) : `log-#${number}`;
        const copy = el('button', 'copy-btn', icon('fa-regular fa-copy'), ' Copy Text');
        copy.type = 'button';
        copy.addEventListener('click', async () => {
            try { await navigator.clipboard.writeText(text); showToast('Copied to clipboard!'); } catch { showToast('Copy failed'); }
        });
        return el('div', 'message-card',
            el('div', 'card-header',
                el('div', 'card-meta',
                    el('span', 'badge-id', icon('fa-solid fa-fingerprint'), ` ${id}`),
                    m.ip ? el('span', 'badge-ip', icon('fa-solid fa-network-wired'), ` IP: ${m.ip}`) : null,
                    /\(Part \d\/\d\)$/.test(text) ? el('span', 'badge-part', icon('fa-solid fa-scissors'), ' Split Part') : null),
                el('div', 'time-stamp', icon('fa-regular fa-clock'), ` ${time}`)),
            el('div', 'message-body', text),
            el('div', 'card-footer', copy));
    }

    function renderMessages() {
        const q = searchInput.value.toLowerCase().trim();
        const hits = loadedMessages
            .map((m, i) => ({ m, number: loadedMessages.length - i }))
            .filter(({ m }) => [textOf(m), m.time, m.ip].some(v => String(v || '').toLowerCase().includes(q)));
        container.replaceChildren(...(hits.length
            ? hits.map(({ m, number }) => messageCard(m, number))
            : [emptyState('fa-solid fa-inbox', 'No messages found', loadedMessages.length
                ? 'No messages match your search criteria.' : 'Your vault is empty. No confessions submitted yet!')]));
    }

    function relativeTime(ms) {
        const s = Math.max(0, Math.floor((Date.now() - ms) / 1000));
        if (s < 60) return `${s}s ago`;
        if (s < 3600) return `${Math.floor(s / 60)}m ago`;
        if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
        return `${Math.floor(s / 86400)}d ago`;
    }

    $('authForm').addEventListener('submit', async e => {
        e.preventDefault();
        const key = $('adminKeyInput').value.trim();
        if (!key) return;
        adminKey = key;
        showError('');
        authBtn.disabled = true;
        authBtn.textContent = 'Unlocking Vault...';
        const problem = await fetchMessages();
        authBtn.disabled = false;
        authBtn.textContent = 'Unlock Vault';
        if (problem) { adminKey = ''; showError(problem); return; }
        $('adminKeyInput').value = '';
        try { sessionStorage.setItem('admin_key', key); } catch { /* storage blocked */ }
    });

    searchInput.addEventListener('input', renderMessages);

    $('refreshBtn').addEventListener('click', async () => {
        const problem = await fetchMessages();
        if (problem === 'Cancelled') return;
        showToast(problem || 'Refreshed vault messages');
        if (!adminKey) showError(problem);
    });

    $('logoutBtn').addEventListener('click', () => { lock(); showError(''); showToast('Vault locked'); });

    // The address can be changed before logging in too, because a dead address blocks the login.
    function changeApi() {
        const entered = prompt('Backend address (leave empty for the default):', apiBaseUrl);
        if (entered === null) return;
        let next = entered.trim().replace(/\/+$/, '');
        try {
            if (next && !/^https?:$/.test(new URL(next).protocol)) throw new Error('protocol');
        } catch { showToast('That is not a valid address'); return; }
        try {
            if (next) localStorage.setItem('api_base_url', next); else localStorage.removeItem('api_base_url');
        } catch { /* storage blocked */ }
        next = next || window.CONFESS_API;
        // The key belongs to the old server, so never send it to a new one by itself.
        if (next !== apiBaseUrl) { apiBaseUrl = next; lock(); showError(''); }
        showToast('Server address saved. Log in again.');
    }
    $('configApiBtn').addEventListener('click', changeApi);
    $('authApiBtn').addEventListener('click', changeApi);

    showOverlay(true);
    if (adminKey) fetchMessages().then(problem => { if (problem && problem !== 'Cancelled') showError(problem); });
})();
