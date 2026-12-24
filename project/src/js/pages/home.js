(function () {
    window.pages = window.pages || {};

    async function mount() {
        if (typeof window.loadMainView === 'function') {
            await window.loadMainView();
        }

        const mainAddContactBtn = document.getElementById('main-add-contact-btn');
        if (mainAddContactBtn) {
            mainAddContactBtn.addEventListener('click', () => {
                if (window.router) {
                    window.router.navigate('/contacts');
                }
            });
        }

        const mainExportSeedBtn = document.getElementById('main-export-seed-btn');
        if (mainExportSeedBtn && typeof window.handleExportSeed === 'function') {
            mainExportSeedBtn.addEventListener('click', (e) => {
                e.preventDefault();
                e.stopPropagation();
                window.handleExportSeed();
            });
        }
    }

    window.pages.home = { mount };
})();
