(function () {
    window.pages = window.pages || {};

    async function mount() {
        if (typeof window.loadContactsView === 'function') {
            await window.loadContactsView();
        }

        const contactsCopyBtn = document.getElementById('contacts-copy-btn');
        if (contactsCopyBtn && typeof window.handleCopyContact === 'function') {
            contactsCopyBtn.addEventListener('click', window.handleCopyContact);
        }

        const contactsSendBtn = document.getElementById('contacts-send-btn');
        if (contactsSendBtn && typeof window.handleContactsSendRequest === 'function') {
            contactsSendBtn.addEventListener('click', window.handleContactsSendRequest);
        }

        const contactsContactInput = document.getElementById('contacts-contact-input');
        if (contactsContactInput && typeof window.handleContactsSendRequest === 'function') {
            contactsContactInput.addEventListener('keypress', (e) => {
                if (e.key === 'Enter') {
                    window.handleContactsSendRequest();
                }
            });
        }

        const inboxBtn = document.getElementById('inbox-btn');
        const contactRequestsBtn = document.getElementById('contact-requests-btn');
        const inboxView = document.getElementById('inbox-view');
        const contactRequestsView = document.getElementById('contact-requests-view');

        function handleTabSelection(selectedBtn) {
            if (selectedBtn && selectedBtn.classList.contains('selected')) return;
            if (inboxBtn) inboxBtn.classList.remove('selected');
            if (contactRequestsBtn) contactRequestsBtn.classList.remove('selected');
            if (selectedBtn) selectedBtn.classList.add('selected');

            if (selectedBtn === inboxBtn) {
                if (inboxView) inboxView.classList.remove('hidden');
                if (contactRequestsView) contactRequestsView.classList.add('hidden');
                if (typeof window.loadInboxChats === 'function') {
                    window.loadInboxChats();
                }
            } else if (selectedBtn === contactRequestsBtn) {
                if (inboxView) inboxView.classList.add('hidden');
                if (contactRequestsView) contactRequestsView.classList.remove('hidden');
                if (typeof window.loadContactRequests === 'function') {
                    window.loadContactRequests();
                }
            }
        }

        if (inboxView) inboxView.classList.remove('hidden');
        if (contactRequestsView) contactRequestsView.classList.add('hidden');

        if (inboxBtn) {
            inboxBtn.addEventListener('click', () => handleTabSelection(inboxBtn));
        }
        if (contactRequestsBtn) {
            contactRequestsBtn.addEventListener('click', () => handleTabSelection(contactRequestsBtn));
        }

        if (typeof window.loadInboxChats === 'function') {
            await window.loadInboxChats();
        }
    }

    window.pages.contacts = { mount };
})();
