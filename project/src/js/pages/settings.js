(function () {
    window.pages = window.pages || {};

    async function mount() {
        if (typeof window.loadSettingsView === 'function') {
            await window.loadSettingsView();
        }

        const exportAccountBtn = document.getElementById('export-account-btn');
        if (exportAccountBtn && typeof window.handleExportSeed === 'function') {
            exportAccountBtn.addEventListener('click', (e) => {
                e.preventDefault();
                e.stopPropagation();
                window.handleExportSeed();
            });
        }

        const importAccountBtn = document.getElementById('import-account-btn');
        if (importAccountBtn && typeof window.handleImportAccount === 'function') {
            importAccountBtn.addEventListener('click', (e) => {
                e.preventDefault();
                e.stopPropagation();
                window.handleImportAccount();
            });
        }

        const deleteMyDataBtn = document.getElementById('delete-my-data-btn');
        if (deleteMyDataBtn && typeof window.handleDeleteMyData === 'function') {
            deleteMyDataBtn.addEventListener('click', (e) => {
                e.preventDefault();
                e.stopPropagation();
                window.handleDeleteMyData();
            });
        }

        if (typeof window.setupAutoDeleteButtons === 'function') {
            window.setupAutoDeleteButtons();
        }
        if (typeof window.setupThemeButtons === 'function') {
            window.setupThemeButtons();
        }
    }

    window.pages.settings = { mount };
})();
