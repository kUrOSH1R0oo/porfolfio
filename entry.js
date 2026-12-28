(function () {
    if (window.mermaid) {
        window.mermaid.initialize({
            startOnLoad: false,
            theme: 'dark',
            securityLevel: 'strict',
            fontFamily: 'var(--font-mono)'
        });
    }

    const SOURCES = {
        writeup: { folder: 'writeup', listPage: 'writeups.html', listLabel: 'Write-Ups' },
        blog: { folder: 'blog', listPage: 'blog.html', listLabel: 'Blog' }
    };

    const els = {
        back: document.getElementById('entryBack'),
        cover: document.getElementById('entryCover'),
        title: document.getElementById('entryTitle'),
        date: document.getElementById('entryDate'),
        tags: document.getElementById('entryTags'),
        body: document.getElementById('entryBody'),
        toc: document.getElementById('entryToc'),
        tocInner: document.getElementById('entryTocInner'),
        progress: document.getElementById('entryProgress')
    };

    function escapeHtml(str) {
        const div = document.createElement('div');
        div.textContent = str == null ? '' : String(str);
        return div.innerHTML;
    }

    function formatDate(dateStr) {
        if (!dateStr) return '';
        const d = new Date(dateStr);
        if (Number.isNaN(d.getTime())) return dateStr;
        return d.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' });
    }

    function tagsMarkup(tags) {
        if (!tags || !tags.length) return '';
        return tags.map((t) => `<span class="content-card-tag">${escapeHtml(t)}</span>`).join('');
    }

    function stripFrontMatter(raw) {
        const match = raw.match(/^---\r?\n[\s\S]*?\r?\n---\r?\n?([\s\S]*)$/);
        return match ? match[1] : raw;
    }

    // --- LaTeX (GitHub-style $...$ / $$...$$) support -----------------
    // Markdown itself would mangle raw LaTeX (underscores -> <em>, etc.),
    // so math is pulled out into placeholders *before* marked.parse runs,
    // then swapped back in as KaTeX-rendered HTML *after* marked.parse
    // runs (right before DOMPurify sanitizes the final markup).

    function protectMath(text, store) {
        // Block math: $$ ... $$ (can span multiple lines)
        text = text.replace(/\$\$([\s\S]+?)\$\$/g, (_, expr) => {
            const idx = store.length;
            store.push({ expr: expr.trim(), display: true });
            return `\u0000MATH${idx}\u0000`;
        });
        // Inline math: $...$ — require no whitespace touching the $ signs
        // so things like "costs $5 or $10" are left alone.
        text = text.replace(/\$(?!\s)([^\n$]+?)(?<!\s)\$/g, (_, expr) => {
            const idx = store.length;
            store.push({ expr: expr.trim(), display: false });
            return `\u0000MATH${idx}\u0000`;
        });
        return text;
    }

    function protectMathOutsideCode(raw) {
        // Skip fenced code blocks and inline code spans so $ inside code
        // is never mistaken for math.
        const store = [];
        const re = /(```[\s\S]*?```|`[^`\n]+`)/g;
        let lastIndex = 0;
        let out = '';
        let m;
        while ((m = re.exec(raw)) !== null) {
            out += protectMath(raw.slice(lastIndex, m.index), store);
            out += m[0];
            lastIndex = re.lastIndex;
        }
        out += protectMath(raw.slice(lastIndex), store);
        return { text: out, store };
    }

    function renderMathPlaceholders(html, store) {
        return html.replace(/\u0000MATH(\d+)\u0000/g, (full, idxStr) => {
            const item = store[Number(idxStr)];
            if (!item) return full;
            if (!window.katex) return escapeHtml(item.expr);
            try {
                return window.katex.renderToString(item.expr, {
                    displayMode: item.display,
                    throwOnError: false,
                    output: 'html'
                });
            } catch (err) {
                return `<span class="math-error">${escapeHtml(item.expr)}</span>`;
            }
        });
    }

    // --- Mermaid diagram support ----------------------------------
    // ```mermaid fenced blocks would otherwise be handed to marked's
    // normal code-block renderer and syntax-highlighted as plain text,
    // so they're pulled out into placeholders *before* marked.parse
    // runs, then swapped back in as <pre class="mermaid"> blocks
    // *after* marked.parse runs (right before DOMPurify sanitizes the
    // final markup). Mermaid itself renders those blocks into SVG
    // afterwards, once the sanitized HTML is in the DOM.

    function protectMermaid(raw) {
        const store = [];
        const text = raw.replace(/```mermaid\r?\n([\s\S]*?)```/g, (_, code) => {
            const idx = store.length;
            store.push(code.replace(/\r\n/g, '\n'));
            return `\u0000MERMAID${idx}\u0000`;
        });
        return { text, store };
    }

    function renderMermaidPlaceholders(html, store) {
        return html.replace(
            /<p>\u0000MERMAID(\d+)\u0000<\/p>|\u0000MERMAID(\d+)\u0000/g,
            (full, idxA, idxB) => {
                const idx = idxA !== undefined ? idxA : idxB;
                const code = store[Number(idx)];
                if (code === undefined) return full;
                return `<pre class="mermaid">${escapeHtml(code)}</pre>`;
            }
        );
    }

    async function renderMermaidDiagrams() {
        if (!window.mermaid || !els.body) return;
        const nodes = els.body.querySelectorAll('pre.mermaid');
        if (!nodes.length) return;
        try {
            await window.mermaid.run({ nodes: Array.from(nodes) });
        } catch (err) {
            nodes.forEach((node) => {
                if (!node.getAttribute('data-processed')) {
                    node.innerHTML = `<span class="math-error">Mermaid render error: ${escapeHtml(err.message || String(err))}</span>`;
                }
            });
        }
    }

    function showError(message) {
        if (els.body) {
            els.body.innerHTML = `<p class="entry-error">${escapeHtml(message)}</p>`;
        }
        if (els.title) els.title.textContent = 'Not found';
        if (els.toc) els.toc.style.display = 'none';
    }

    // Shown instead of the content while a box is still active
    function showLocked() {
        document.body.classList.add('box-locked');
        document.querySelector('.mascot')?.classList.remove('show');
        if (els.toc) els.toc.style.display = 'none';
        els.body.innerHTML = `
            <div class="locked-box">
                <div class="locked-say">
                    <svg viewBox="0 0 230 174" aria-hidden="true">
                        <path fill="#fff" stroke="#0a0a0a" stroke-width="3.5" stroke-linejoin="round"
                            d="M112 6C176 3 225 38 224 78C224 108 204 128 178 139Q186 158 205 171Q170 165 147 148C136 151 124 152 112 151C50 153 5 120 6 79C5 39 51 8 112 6Z"/>
                    </svg>
                    <p>Solve it yourself first, will you?! &gt;//&lt;</p>
                </div>
                <img src="assets/mascot_hmph.svg" alt="Pouting anime girl with folded arms" width="600" height="600">
                <small>This box is still active. The write-up will be posted once it retires.</small>
            </div>`;
    }

    function buildToc() {
        if (!els.body || !els.tocInner) return;

        const headings = Array.from(els.body.querySelectorAll('h2, h3'));
        if (headings.length < 2) {
            if (els.toc) els.toc.style.display = 'none';
            return;
        }

        const usedIds = new Set();
        const links = headings.map((h, i) => {
            let id = h.id;
            if (!id) {
                id = h.textContent
                    .toLowerCase()
                    .replace(/[^a-z0-9]+/g, '-')
                    .replace(/(^-+|-+$)/g, '') || `section-${i}`;
                let unique = id;
                let n = 2;
                while (usedIds.has(unique)) {
                    unique = `${id}-${n++}`;
                }
                id = unique;
                h.id = id;
            }
            usedIds.add(id);
            const level = h.tagName === 'H3' ? ' toc-level-3' : '';
            return `<a href="#${id}" class="toc-link${level}" data-target="${id}">${escapeHtml(h.textContent)}</a>`;
        });

        els.tocInner.innerHTML = `<span class="entry-toc-label">On this page</span><nav>${links.join('')}</nav>`;

        const tocLinks = els.tocInner.querySelectorAll('.toc-link');
        const linkFor = new Map();
        tocLinks.forEach((a) => linkFor.set(a.dataset.target, a));

        const headingObserver = new IntersectionObserver(
            (entries) => {
                entries.forEach((entry) => {
                    const link = linkFor.get(entry.target.id);
                    if (!link) return;
                    if (entry.isIntersecting) {
                        tocLinks.forEach((a) => a.classList.remove('active'));
                        link.classList.add('active');
                    }
                });
            },
            { rootMargin: '-15% 0px -70% 0px', threshold: 0 }
        );

        headings.forEach((h) => headingObserver.observe(h));
    }

    function initProgressBar() {
        if (!els.progress || !els.body) return;

        const update = () => {
            const rect = els.body.getBoundingClientRect();
            const total = rect.height - window.innerHeight;
            const scrolled = window.scrollY - (els.body.offsetTop || 0) + window.innerHeight * 0.2;
            const pct = total > 0 ? Math.min(100, Math.max(0, (scrolled / total) * 100)) : 0;
            els.progress.style.width = `${pct}%`;
        };

        window.addEventListener('scroll', update, { passive: true });
        window.addEventListener('resize', update);
        update();
    }

    function highlightCode() {
        if (window.hljs && els.body) {
            els.body.querySelectorAll('pre code').forEach((block) => window.hljs.highlightElement(block));
        }
    }

    async function init() {
        const params = new URLSearchParams(window.location.search);
        const type = params.get('type');
        const slug = params.get('slug');
        const source = SOURCES[type];

        if (els.back) {
            els.back.href = source ? source.listPage : 'index.html';
            els.back.textContent = source ? `← Back to ${source.listLabel}` : '← Back home';
        }

        if (!source || !slug) {
            showError('Missing or invalid link. Head back and pick an entry from the list.');
            return;
        }

        let entry;
        try {
            const res = await fetch(`${source.folder}/manifest.json`, { cache: 'no-store' });
            if (!res.ok) throw new Error(`HTTP ${res.status}`);
            const entries = await res.json();
            entry = (Array.isArray(entries) ? entries : []).find(
                (e) => e.slug === slug || e.file === slug
            );
        } catch (err) {
            showError(`Couldn't load ${source.folder}/manifest.json (${err.message}).`);
            return;
        }

        if (!entry) {
            showError("That entry couldn't be found. It may have been moved or removed.");
            return;
        }

        document.title = `${entry.title} — Kur0Sh1r0`;
        if (els.title) els.title.textContent = entry.title || '';
        if (els.date) els.date.textContent = entry.date ? formatDate(entry.date) : '';
        if (els.tags) els.tags.innerHTML = tagsMarkup(entry.tags);
        if (els.cover) {
            els.cover.innerHTML = entry.cover
                ? `<img src="${escapeHtml(entry.cover)}" alt="">`
                : '';
            els.cover.style.display = entry.cover ? '' : 'none';
        }
        if (els.body) els.body.innerHTML = '<p class="entry-loading">Loading…</p>';

        try {
            const res = await fetch(`${source.folder}/${entry.file}`, { cache: 'no-store' });
            if (!res.ok) throw new Error(`HTTP ${res.status}`);
            const raw = await res.text();
            const body = stripFrontMatter(raw);
            if (type === 'writeup' && /box\s+(is\s+)?still\s+active/i.test(raw)) {
                showLocked();
                return;
            }
            const { text: bodyWithoutMermaid, store: mermaidStore } = protectMermaid(body);
            const { text: bodyWithPlaceholders, store: mathStore } = protectMathOutsideCode(bodyWithoutMermaid);
            let html = window.marked ? window.marked.parse(bodyWithPlaceholders) : escapeHtml(bodyWithPlaceholders);
            html = renderMathPlaceholders(html, mathStore);
            html = renderMermaidPlaceholders(html, mermaidStore);
            if (els.body) {
                els.body.innerHTML = window.DOMPurify ? window.DOMPurify.sanitize(html) : html;
            }
            highlightCode();
            buildToc();
            initProgressBar();
            await renderMermaidDiagrams();
        } catch (err) {
            showError(`Couldn't load this entry (${err.message}).`);
        }
    }

    document.addEventListener('DOMContentLoaded', init);
})();
