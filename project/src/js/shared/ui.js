(function () {
    function applyTheme(theme) {
        if (theme === 'light') {
            document.documentElement.classList.add('light-theme');
            document.body.classList.add('light-theme');
        } else {
            document.documentElement.classList.remove('light-theme');
            document.body.classList.remove('light-theme');
        }
    }

    function escapeHtml(text) {
        const div = document.createElement('div');
        div.textContent = text;
        return div.innerHTML;
    }

    function formatFileSize(bytes) {
        if (bytes === 0) return '0 Bytes';
        const k = 1024;
        const sizes = ['Bytes', 'KB', 'MB', 'GB'];
        const i = Math.floor(Math.log(bytes) / Math.log(k));
        return Math.round(bytes / Math.pow(k, i) * 100) / 100 + ' ' + sizes[i];
    }

    function typeText(element, text, speed = 30) {
        let index = 0;
        element.textContent = '';

        const interval = setInterval(() => {
            if (index < text.length) {
                element.textContent += text[index];
                index++;
            } else {
                clearInterval(interval);
            }
        }, speed);

        return interval;
    }

    function typeTextReverse(element, text, speed = 30) {
        let index = text.length;

        const interval = setInterval(() => {
            if (index > 0) {
                index--;
                element.textContent = text.substring(0, index);
            } else {
                clearInterval(interval);
                element.textContent = '';
            }
        }, speed);

        return interval;
    }

    function setupConnectionOverlay() {
        const connectionLostOverlay = document.getElementById('connection-lost-overlay');
        if (connectionLostOverlay) {
            connectionLostOverlay.addEventListener('click', () => {
                window.location.reload();
            });
        }
    }

    window.ui = {
        applyTheme,
        escapeHtml,
        formatFileSize,
        typeText,
        typeTextReverse,
        setupConnectionOverlay
    };
})();
