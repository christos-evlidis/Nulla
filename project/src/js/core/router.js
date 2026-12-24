(function () {
    const ROUTES = {
        '/': {
            template: '/html/pages/landing.html',
            pageKey: 'landing',
            isLanding: true
        },
        '/home': {
            template: '/html/pages/home.html',
            pageKey: 'home',
            isLanding: false
        },
        '/contacts': {
            template: '/html/pages/contacts.html',
            pageKey: 'contacts',
            isLanding: false
        },
        '/settings': {
            template: '/html/pages/settings.html',
            pageKey: 'settings',
            isLanding: false
        }
    };

    const BASE_PATH = window.location.pathname.startsWith('/nulla') ? '/nulla' : '';

    const templateCache = new Map();
    let currentRoute = null;
    let currentPageController = null;

    function normalizePath(path) {
        if (!path || path === '') return '/';
        let clean = path.split('?')[0].split('#')[0];
        if (BASE_PATH && clean.startsWith(BASE_PATH)) {
            clean = clean.slice(BASE_PATH.length) || '/';
        }
        return ROUTES[clean] ? clean : '/';
    }

    function toBrowserPath(route) {
        if (!BASE_PATH) return route;
        return route === '/' ? BASE_PATH + '/' : BASE_PATH + route;
    }

    async function loadTemplate(url) {
        if (templateCache.has(url)) {
            return templateCache.get(url);
        }
        const response = await fetch(url, { cache: 'no-cache' });
        if (!response.ok) {
            throw new Error(`Failed to load route template: ${url}`);
        }
        const html = await response.text();
        templateCache.set(url, html);
        return html;
    }

    async function renderRoute(path) {
        const route = normalizePath(path);
        const config = ROUTES[route];
        const html = await loadTemplate(config.template);

        if (currentPageController && typeof currentPageController.unmount === 'function') {
            currentPageController.unmount();
        }

        const landingMount = document.getElementById('landing-mount');
        const appShell = document.getElementById('app-shell');
        const pageMount = document.getElementById('page-mount');

        if (config.isLanding) {
            if (appShell) appShell.classList.add('hidden');
            if (pageMount) pageMount.innerHTML = '';
            if (landingMount) landingMount.innerHTML = html;
        } else {
            if (landingMount) landingMount.innerHTML = '';
            if (appShell) appShell.classList.remove('hidden');
            if (pageMount) pageMount.innerHTML = html;
            if (window.nav && typeof window.nav.updateActiveLink === 'function') {
                window.nav.updateActiveLink(route);
            }
        }

        currentRoute = route;
        const pageController = window.pages && window.pages[config.pageKey];
        currentPageController = pageController || null;

        if (pageController && typeof pageController.mount === 'function') {
            await pageController.mount();
        }
    }

    async function navigate(path, options = {}) {
        const route = normalizePath(path);
        if (currentRoute === route && !options.force) {
            return;
        }

        const browserPath = toBrowserPath(route);
        if (options.replace) {
            history.replaceState({ route }, '', browserPath);
        } else if (window.location.pathname !== browserPath) {
            history.pushState({ route }, '', browserPath);
        }

        await renderRoute(route);
    }

    async function start(initialPath) {
        const route = normalizePath(initialPath || window.location.pathname);
        history.replaceState({ route }, '', toBrowserPath(route));
        await renderRoute(route);
    }

    window.addEventListener('popstate', (event) => {
        const route = (event.state && event.state.route) || window.location.pathname;
        renderRoute(route);
    });

    window.router = {
        navigate,
        start,
        getCurrentRoute: () => currentRoute
    };
})();
