(function () {
    window.pages = window.pages || {};

    let hoverTimeout = null;
    let typeInterval = null;
    let reverseTypeInterval = null;

    function clearTypingTimers() {
        if (hoverTimeout) {
            clearTimeout(hoverTimeout);
            hoverTimeout = null;
        }
        if (typeInterval) {
            clearInterval(typeInterval);
            typeInterval = null;
        }
        if (reverseTypeInterval) {
            clearInterval(reverseTypeInterval);
            reverseTypeInterval = null;
        }
    }

    function setupHoverTyping() {
        const signUpTitle = document.querySelector('.landing-content h1');
        const titleHoverText = document.getElementById('title-hover-text');
        const thirdHoverText = document.getElementById('third-hover-text');

        if (!signUpTitle || !thirdHoverText) return;

        const text = 'Latin word for "nothing"';

        signUpTitle.addEventListener('mouseenter', () => {
            clearTypingTimers();
            if (titleHoverText) {
                titleHoverText.classList.remove('visible');
                titleHoverText.textContent = '';
            }

            hoverTimeout = setTimeout(() => {
                thirdHoverText.classList.add('visible');
                typeInterval = window.ui.typeText(thirdHoverText, text, 15);
            }, 200);
        });

        signUpTitle.addEventListener('mouseleave', () => {
            clearTypingTimers();

            const currentText = thirdHoverText.textContent;
            if (currentText.length > 0) {
                reverseTypeInterval = window.ui.typeTextReverse(thirdHoverText, currentText, 12);
                setTimeout(() => {
                    thirdHoverText.classList.remove('visible');
                }, currentText.length * 12);
            } else {
                thirdHoverText.classList.remove('visible');
                thirdHoverText.textContent = '';
            }
        });
    }

    async function mount() {
        if (typeof window.loadLandingPage === 'function') {
            await window.loadLandingPage();
        }

        const signUpBtn = document.getElementById('sign-up-btn');
        if (signUpBtn && typeof window.handleSignUp === 'function') {
            signUpBtn.addEventListener('click', window.handleSignUp);
        }

        const landingImportSeedBtn = document.getElementById('landing-import-seed-btn');
        if (landingImportSeedBtn && typeof window.handleImportAccount === 'function') {
            landingImportSeedBtn.addEventListener('click', (e) => {
                e.preventDefault();
                e.stopPropagation();
                window.handleImportAccount();
            });
        }

        setupHoverTyping();
    }

    function unmount() {
        clearTypingTimers();
    }

    window.pages.landing = { mount, unmount };
})();
