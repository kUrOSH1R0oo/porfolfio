// Anime mascot for write-up pages. Preview instantly with ?mascot=now in the URL.
(function () {
    const IMAGE = 'assets/anime_girl_hi_green.svg';
    const MESSAGE = 'Enjoy Reading my master\u2019s writeups!!^^';
    const EVERY_MS = 60 * 1000;
    const STAY_MS = 9 * 1000;

    const params = new URLSearchParams(location.search);
    // entry.html is shared with the blog, so skip blog posts
    if (location.pathname.includes('entry') && params.get('type') !== 'writeup') return;

    const style = document.createElement('style');
    style.textContent = `
        .mascot { position: fixed; right: 8px; bottom: 8px; z-index: 95; width: 190px; visibility: hidden;
            transform: translateY(calc(200% + 20px)); transition: transform .6s cubic-bezier(.34,1.56,.64,1), visibility 0s .6s; pointer-events: none; }
        .mascot.show { visibility: visible; transform: none; transition: transform .6s cubic-bezier(.34,1.56,.64,1); }
        .mascot img { display: block; box-sizing: border-box; width: 100%; height: auto; background: #fff; border: 3px solid #00ff7f; border-radius: 18px; box-shadow: 0 0 18px rgba(0,255,127,.45); }
        .mascot-bubble { position: absolute; right: 34%; bottom: calc(100% + 6px); width: 190px; padding: 22px 18px; text-align: center;
            font: 700 15px/1.4 'Comic Neue', 'Comic Sans MS', 'Chalkboard SE', cursive; color: #07110c; background: #fff;
            border: 3px solid #07110c; border-radius: 50%; box-shadow: 0 0 0 2px #00ff7f, 0 0 18px rgba(0,255,127,.45); }
        .mascot-bubble::after { content: ''; position: absolute; right: 8px; bottom: -6px; width: 26px; height: 22px;
            background: #fff; border-right: 3px solid #07110c; transform: skew(38deg) rotate(12deg); }
        .mascot button { position: absolute; top: 0; right: 0; width: 26px; height: 26px; border-radius: 50%; cursor: pointer;
            background: #0b100f; color: #00ff7f; border: 1px solid #00b35a; pointer-events: auto; }
        @media (max-width: 600px) { .mascot { width: 130px; } .mascot-bubble { width: 160px; padding: 16px 12px; font-size: 13px; } }
        @media (prefers-reduced-motion: reduce) { .mascot, .mascot.show { transition: none; } }
    `;
    document.head.appendChild(style);

    const box = document.createElement('div');
    box.className = 'mascot';
    box.innerHTML = `<div class="mascot-bubble" role="status"></div>
        <img alt="Anime girl waving hello" width="640" height="640">
        <button type="button" aria-label="Close mascot">\u2715</button>`;
    document.body.appendChild(box);

    const bubble = box.querySelector('.mascot-bubble');
    let hideTimer;
    const hide = () => box.classList.remove('show');
    const img = box.querySelector('img');
    const show = () => {
        if (document.hidden) return;
        // The picture is large, so download it only when she first appears
        if (!img.getAttribute('src')) {
            img.onload = show;
            img.src = IMAGE;
            return;
        }
        clearTimeout(hideTimer);
        bubble.textContent = MESSAGE;
        box.classList.add('show');
        hideTimer = setTimeout(hide, STAY_MS);
    };

    box.querySelector('button').addEventListener('click', hide);
    setInterval(show, EVERY_MS);
    if (params.get('mascot') === 'now') setTimeout(show, 500);
})();
