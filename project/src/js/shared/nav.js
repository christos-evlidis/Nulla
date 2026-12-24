(function () {
    function updateActiveLink(route) {
        document.querySelectorAll('.nav-link[data-route]').forEach((link) => {
            if (link.getAttribute('data-route') === route) {
                link.classList.add('active');
            } else {
                link.classList.remove('active');
            }
        });
    }

    function setupNavTitleHoverTyping() {
        const navTitle = document.querySelector('.nav-title');
        const navTitleWrapper = document.querySelector('.nav-title-wrapper');
        const navTitleHoverText = document.getElementById('nav-title-hover-text');
        if (!navTitle || !navTitleHoverText) return;

        const hoverText = 'An identity-less, end-to-end encrypted communication system.';
        let hasTyped = false;
        let hoverTimeout = null;

        function startTyping() {
            if (hasTyped) return;

            hoverTimeout = setTimeout(() => {
                if (hasTyped) return;
                hasTyped = true;
                navTitleHoverText.classList.add('visible');
                window.ui.typeText(navTitleHoverText, hoverText, 30);
            }, 1000);
        }

        function stopTyping() {
            if (hoverTimeout) {
                clearTimeout(hoverTimeout);
                hoverTimeout = null;
            }
        }

        if (navTitleWrapper) {
            navTitleWrapper.addEventListener('mouseenter', startTyping);
            navTitleWrapper.addEventListener('mouseleave', stopTyping);
        } else {
            navTitle.addEventListener('mouseenter', startTyping);
            navTitle.addEventListener('mouseleave', stopTyping);
        }
    }

    function setupNav() {
        document.querySelectorAll('.nav-link[data-route]').forEach((link) => {
            link.addEventListener('click', (e) => {
                e.preventDefault();
                const route = link.getAttribute('data-route');
                if (route && window.router) {
                    window.router.navigate(route);
                }
            });
        });

        const logoutLink = document.getElementById('logout-link');
        if (logoutLink) {
            logoutLink.addEventListener('click', (e) => {
                e.preventDefault();
                e.stopPropagation();
                if (typeof window.handleLogout === 'function') {
                    window.handleLogout();
                }
            });
        }

        setupNavTitleHoverTyping();
    }

    window.nav = {
        setupNav,
        updateActiveLink
    };
})();
