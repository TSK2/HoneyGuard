(function () {
    'use strict';

    // 모바일 메뉴 토글
    var toggle = document.querySelector('.nav-toggle');
    var menu = document.getElementById('menu');
    if (toggle && menu) {
        toggle.addEventListener('click', function () {
            var open = menu.classList.toggle('open');
            toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
        });
        menu.addEventListener('click', function (e) {
            if (e.target.tagName === 'A') {
                menu.classList.remove('open');
                toggle.setAttribute('aria-expanded', 'false');
            }
        });
    }

    var year = document.getElementById('year');
    if (year) year.textContent = String(new Date().getFullYear());

    // 서비스 상태 표시 (내부 정보 없이 정상/점검 여부만, textContent 사용으로 XSS 불가)
    var el = document.getElementById('svc-status');
    if (!el) return;
    var label = el.querySelector('.label');
    var TEXT = { operational: '모든 서비스 정상 운영 중', degraded: '일부 서비스 점검 중', unknown: '서비스 상태 확인 불가' };

    function render(state) {
        if (!TEXT[state]) state = 'unknown';
        el.setAttribute('data-state', state);
        label.textContent = TEXT[state];
    }

    function check() {
        if (document.hidden) return; // 탭이 안 보이면 요청하지 않음 (서버 부하 절감)
        fetch('/api/public/health', { cache: 'no-store' })
            .then(function (r) { return r.ok ? r.json() : { status: 'unknown' }; })
            .then(function (d) { render(d && d.status); })
            .catch(function () { render('unknown'); });
    }

    check();
    setInterval(check, 60000);
    document.addEventListener('visibilitychange', function () { if (!document.hidden) check(); });
})();
