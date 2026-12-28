// Anime mascot for write-up pages: greets on open, then returns every minute.
(function () {
    const IMAGE = 'assets/mascot_girl.svg';
    const MESSAGES = [
        'Enjoy reading my master\u2019s writeups!!^^',
        'Typing it yourself makes you stronger, ne~? \u2661',
        'Ctrl+C can\u2019t copy master\u2019s brain, ehehe~',
        'Peeking is okay\u2026 but try it first, okay? >//<',
        'Understand the why, not just the flag~!'
    ];
    const EVERY_MS = 60 * 1000;
    const STAY_MS = 9 * 1000;

    const params = new URLSearchParams(location.search);
    // entry.html is shared with the blog, so skip blog posts
    if (location.pathname.includes('entry') && params.get('type') !== 'writeup') return;

    const font = document.createElement('link');
    font.rel = 'stylesheet';
    font.href = 'https://fonts.googleapis.com/css2?family=Comic+Neue:ital,wght@1,700&display=swap';
    document.head.appendChild(font);

    const style = document.createElement('style');
    style.textContent = `
        .mascot { position: fixed; left: 0; bottom: 0; z-index: 95; width: 220px; visibility: hidden; pointer-events: none;
            transform: translateY(calc(200% + 20px)); transition: transform .6s cubic-bezier(.34,1.56,.64,1), visibility 0s .6s; }
        .mascot.show { visibility: visible; transform: none; transition: transform .6s cubic-bezier(.34,1.56,.64,1); }
        .mascot img { display: block; width: 100%; height: auto; }
        .mascot-say { position: absolute; left: 52%; bottom: 84%; width: 230px; height: 174px; }
        .mascot.show .mascot-say { animation: mascot-pop .45s .45s cubic-bezier(.34,1.8,.64,1) both; transform-origin: 15% 100%; }
        .mascot-say svg { position: absolute; inset: 0; width: 100%; height: 100%; overflow: visible; transform: scaleX(-1);
            filter: drop-shadow(0 0 10px rgba(0,255,127,.55)); }
        .mascot-bubble { position: absolute; left: 12%; right: 12%; top: 13%; height: 60%; display: grid; place-content: center;
            text-align: center; text-transform: uppercase; color: #0a0a0a;
            font: italic 700 16px/1.2 'Comic Neue', 'Comic Sans MS', cursive; }
        @keyframes mascot-pop { from { opacity: 0; transform: scale(.3); } }
        @media (max-width: 600px) { .mascot { width: 140px; } .mascot-say { width: 170px; height: 129px; left: 45%; }
            .mascot-bubble { font-size: 12px; } }
        @media (prefers-reduced-motion: reduce) { .mascot, .mascot.show { transition: none; } .mascot.show .mascot-say { animation: none; } }
    `;
    document.head.appendChild(style);

    const box = document.createElement('div');
    box.className = 'mascot';
    // Hand-inked oval with a tail pointing down at her, plus a second loose ink stroke
    box.innerHTML = `<div class="mascot-say">
            <svg viewBox="0 0 230 174" aria-hidden="true">
                <path fill="#fff" stroke="#0a0a0a" stroke-width="3.5" stroke-linejoin="round"
                    d="M112 6C176 3 225 38 224 78C224 108 204 128 178 139Q186 158 205 171Q170 165 147 148C136 151 124 152 112 151C50 153 5 120 6 79C5 39 51 8 112 6Z"/>
                <path fill="none" stroke="#0a0a0a" stroke-width="1.5" stroke-linecap="round"
                    d="M28 38C52 14 92 3 130 7M214 104C204 124 188 135 172 141M12 96C19 116 36 132 60 142"/>
            </svg>
            <div class="mascot-bubble" role="status"></div>
        </div>
        <img alt="Anime girl waving hello" width="600" height="600">`;
    document.body.appendChild(box);

    const bubble = box.querySelector('.mascot-bubble');
    let hideTimer;
    let queue = [];
    let last = '';
    // Random order, all five before any repeats, and never the same line twice in a row
    const nextMessage = () => {
        if (!queue.length) {
            queue = [...MESSAGES].sort(() => Math.random() - 0.5);
            if (queue[queue.length - 1] === last) queue.reverse();
        }
        last = queue.pop();
        return last;
    };
    const hide = () => box.classList.remove('show');
    const img = box.querySelector('img');
    const show = () => {
        if (document.hidden || document.body.classList.contains('box-locked')) return;
        // Wait until the write-up has loaded, so we know whether its box is still active
        if (document.querySelector('.entry-loading')) {
            setTimeout(show, 300);
            return;
        }
        // The picture is large, so download it only when she first appears
        if (!img.getAttribute('src')) {
            img.onload = show;
            img.src = IMAGE;
            return;
        }
        clearTimeout(hideTimer);
        bubble.textContent = nextMessage();
        box.classList.add('show');
        hideTimer = setTimeout(hide, STAY_MS);
    };

    setInterval(show, EVERY_MS);
    setTimeout(show, 500); // greet as soon as the page opens
})();
