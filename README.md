<div align="center">

# Nulla

**An identity-less, end-to-end encrypted communication platform with authenticated ephemeral key exchange and zero-knowledge message relay.**

[![Web App](https://img.shields.io/badge/Client-Web_Crypto_%2B_SPA-4285F4?logo=googlechrome&logoColor=white)](#architecture-overview)
[![JavaScript](https://img.shields.io/badge/JavaScript-Vanilla_ES6%2B-F7DF1E?logo=javascript&logoColor=black)](#project-structure)
[![Python](https://img.shields.io/badge/Backend-Flask_%2B_WebSockets-3776AB?logo=python&logoColor=white)](#backend-api--database-design)
[![Security](https://img.shields.io/badge/Encryption-ECDH_%2B_ECDSA_%2B_AES--GCM-0F9D58)](#security--cryptographic-model)

</div>

---

## Overview

**Nulla** is a full-stack, identity-less messaging web application built with a zero-dependency Web Crypto API frontend paired with a modular Python/Flask REST and WebSocket relay backend.

Designed with **anonymity, zero-knowledge transport, and cryptographic identity** as first-class principles, Nulla eliminates usernames, emails, phone numbers, and user profiles. Accounts are defined purely by locally generated `ECDSA` (`P-256`) and `ECDH` (`P-256`) key pairs stored in IndexedDB. All contact handshakes, session key derivations (`HKDF-SHA256`), and message/file encryptions (`AES-256-GCM`) occur **entirely on the client**, ensuring the server never has access to private keys, session keys, or plaintext content.

---

## Key Features

- **Cryptographic Identity (No PII Required):** Generates a random 256-bit base64url contact identifier alongside `ECDSA` signing and `ECDH` key-agreement key pairs using the browser's native Web Crypto API.
- **Authenticated Diffie-Hellman Handshake:** Establishes pairwise sessions via a 3-step WebSocket handshake (`dh_init` -> `dh_response` -> `dh_finish`) signed with `ECDSA-SHA256` over canonical payloads to prevent Man-in-the-Middle (MitM) and replay attacks.
- **Directional Session Keys via HKDF:** Derives asymmetric send (`kSend`) and receive (`kRecv`) `AES-256-GCM` keys plus a deterministic `sessionId` from the shared secret using `HKDF-SHA256` with domain-separated info strings.
- **End-to-End Encrypted Text & File Sharing:** Encrypts both text messages and binary file attachments (including encrypted file metadata) with 96-bit IVs constructed from random 32-bit prefixes and monotonic 64-bit per-direction counters.
- **Trust On First Use (TOFU) & Portable Encrypted Backups:** Pins peer signing public keys locally in IndexedDB to detect key substitution, and exports/imports full account state as `.nulla` backup packages encrypted via `PBKDF2-HMAC-SHA256` (1,000,000 iterations) and `AES-256-GCM` with Additional Authenticated Data (AAD).

---

## Architecture Overview

The system is divided into an isolated client-side SPA/crypto layer and a modular real-time relay server:

```mermaid
flowchart LR
    subgraph Client ["Browser Client (Vanilla SPA)"]
        Router["SPA Router<br/>(History API + Static Pages)"]
        UI["Application UI<br/>(Landing, Home, Contacts & Settings)"]
        Crypto["Web Crypto Engine<br/>(ECDSA, ECDH, HKDF, AES-GCM)"]
        IDB[("IndexedDB<br/>(Keys, Sessions, Nonces & Cache)")]
    end

    subgraph Server ["Relay Backend (Python / Flask / Gevent)"]
        API["REST API (/api)<br/>+ Challenge-Response Auth"]
        WS["WebSocket Hub (/ws)<br/>+ In-Memory Presence"]
        DB[("SQLite (sqlite3)<br/>(Public Keys & Ciphertext)")]
    end

    Router -->|"Mount Static HTML"| UI
    UI <-->|"Encrypt / Decrypt / Sign"| Crypto
    UI <-->|"Persist Identity & State"| IDB
    Crypto <-->|"Nonce Counters & Keys"| IDB
    UI <-->|"ECDSA Auth & Ciphertext Fetch"| API
    UI <-->|"DH Handshake & Live Ciphertext"| WS
    API <-->|"Parameterized SQL"| DB
    WS <-->|"Store Ciphertext & Route Events"| DB
```

### Engineering Highlights

- **Zero-Knowledge Challenge-Response Authentication:** Instead of passwords, `/api/auth/challenge` issues a time-bound cryptographic nonce that the client signs with its private `ECDSA` key; `/api/auth/verify` validates the signature against the registered public JWK and issues a 24-hour `HS256` JWT.
- **No-Reload Client-Side Routing (`project/src/js/core/router.js`):** Uses the History API (`pushState` / `popstate`) to load and cache plain static HTML route files (`/`, `/home`, `/contacts`, `/settings`) into the persistent app shell without reloading the page or dropping the active WebSocket connection.
- **Lightweight Modular Backend (`project/backend/`):** Uses `gevent` monkey-patching and `flask-sock` for concurrent HTTP + WebSocket handling, Flask Blueprints for clean route separation, and Python's built-in `sqlite3` directly with parameterized queries and foreign-key cascades.
- **Non-Blocking UI Decryption Pipeline:** Batches and yields message and binary attachment decryption across animation frames (`requestAnimationFrame`) while caching decrypted payloads in IndexedDB (`decryptedMessages`) for instant chat switching.

---

## Security & Cryptographic Model

| Layer | Implementation | Purpose |
| :--- | :--- | :--- |
| **Account Identity** | 256-bit CSPRNG `userId` + `ECDSA` (`P-256`) + `ECDH` (`P-256`) | Passwordless, identity-less account creation without PII |
| **Server Authentication** | Challenge nonce signed via `ECDSA-SHA256` -> `HS256` JWT | Proves ownership of `userId` without transmitting private keys |
| **Key Exchange** | Authenticated `ECDH` (`P-256`) + canonical payload `ECDSA` signatures | Prevents MitM tampering and binds handshakes to user IDs & nonces |
| **Key Derivation** | `HKDF-SHA256` (`nulla-v1` salt + directional `A->B` / `B->A` info) | Separates `kSend`, `kRecv`, and `sessionId` per conversation |
| **Message & File Encryption** | `AES-256-GCM` with 4-byte random prefix + 8-byte monotonic counter IV | Authenticated encryption preventing nonce reuse and tampering |
| **Peer Verification** | Trust On First Use (TOFU) key pinning in IndexedDB (`trustedKeys`) | Detects unauthorized remote signing key rotation or substitution |
| **Account Backup (`.nulla`)** | `PBKDF2-SHA256` (1,000,000 iterations) + `AES-256-GCM` with AAD | Protects exported identity, session keys, and message cache at rest |

---

## Backend API & Database Design

### REST Endpoints (`/api`)

| Method | Endpoint | Auth | Description |
| :--- | :--- | :--- | :--- |
| `POST` | `/api/register` | None | Registers a `userId` alongside its `signPublicKeyJwk` and `dhPublicKeyJwk` (`200`). |
| `POST` | `/api/auth/challenge` | None | Generates and stores a 30-minute cryptographic challenge `nonce` for `userId` (`200`). |
| `POST` | `/api/auth/verify` | Signature | Verifies the `ECDSA` signature over `nonce` and returns a 24-hour `Bearer` JWT (`200` / `401`). |
| `POST` | `/api/contacts/request` | `Bearer` JWT | Sends a contact request or auto-establishes a chat if a mutual pending request exists (`200`). |
| `GET` | `/api/contacts/requests/incoming` | `Bearer` JWT | Lists pending incoming contact requests for the authenticated user (`200`). |
| `GET` | `/api/contacts/requests/outgoing` | `Bearer` JWT | Lists pending outgoing contact requests sent by the authenticated user (`200`). |
| `POST` | `/api/contacts/requests/<id>/accept` | `Bearer` JWT | Verifies peer online status and triggers the real-time `ECDH` key exchange (`200` / `400`). |
| `POST` | `/api/contacts/requests/<id>/reject` | `Bearer` JWT | Rejects and deletes a pending incoming contact request (`200`). |
| `GET` | `/api/chats` | `Bearer` JWT | Retrieves all established chat channels (`userA::userB`) for the user (`200`). |
| `POST` | `/api/chats/establish` | `Bearer` JWT | Finalizes chat creation and cleans up pending contact requests after `dh_finish` (`200`). |
| `GET` | `/api/chats/<chatId>/messages` | `Bearer` JWT | Fetches paginated encrypted messages and encrypted file metadata for a chat (`200`). |
| `DELETE` | `/api/chats/<chatId>` | `Bearer` JWT | Deletes a chat and all associated ciphertext messages, notifying the peer via WebSocket (`200`). |
| `DELETE` | `/api/account/delete` | `Bearer` JWT | Permanently wipes the user, chats, messages, requests, and nonces from the server (`200`). |

### WebSocket Protocol (`/ws?token=<JWT>`)

- **Contact Lifecycle:** `contact_request`, `contact_request_response`, `contact_request_accepted`, `contact_request_rejected`
- **Authenticated DH Handshake:** `dh_init`, `dh_response`, `dh_finish` (relays ephemeral/static ECDH public keys, nonces, and ECDSA signatures)
- **Messaging & Ephemeral Events:** `send_message`, `new_message`, `message_sent`, `typing`, `chat_deleted`, `user_deleted`

### Database Schema (SQLite via `sqlite3`)

- **`users`**: `userId (PK)`, `signPublicKeyJwk (TEXT)`, `dhPublicKeyJwk (TEXT)`, `createdAt (TEXT)`
- **`contact_requests`**: `requestId (PK)`, `fromUserId (FK)`, `toUserId (FK)`, `status (TEXT)`, `createdAt (TEXT)`, `respondedAt (TEXT)`
- **`chats`**: `chatId (PK)`, `userA (FK)`, `userB (FK)`, `createdAt (TEXT)`
- **`messages`**: `msgId (PK)`, `chatId (FK, INDEX)`, `sessionId (TEXT, INDEX)`, `senderId (FK)`, `timestamp (TEXT, INDEX)`, `ciphertext (TEXT)`, `iv (TEXT)`, `ciphertext_len (INTEGER)`, `isFile (INTEGER)`, `encryptedMetadata (TEXT)`, `encryptedMetadataIv (TEXT)`
- **`nonces`**: `nonce (PK)`, `userId (FK, INDEX)`, `expiresAt (INTEGER, INDEX)`, `createdAt (INTEGER)`

---

## Project Structure

```text
Nulla/
├── .gitignore                                              # Ignored build artifacts, virtualenvs, local DBs, and .nulla backups
├── README.md                                               # Project documentation and architectural reference
└── project/                                                # Core application workspace
    ├── backend/                                            # Modular Python Flask REST & WebSocket relay backend
    │   ├── app.py                                          # Entry point (Gevent patch, Flask app, Blueprints, WebSocket init)
    │   ├── config.py                                       # Environment paths, SQLite DB path, JWT and frontend settings
    │   ├── db.py                                           # Built-in sqlite3 connection helper and schema initialization
    │   ├── extensions.py                                   # Shared Flask-Sock instance
    │   ├── requirements.txt                                # Python dependencies (Flask, Flask-CORS, flask-sock, PyJWT, cryptography, gevent)
    │   ├── routes/                                         # Flask Blueprints
    │   │   ├── account.py                                  # /api/account/delete
    │   │   ├── auth.py                                     # /api/register, /api/auth/challenge, /api/auth/verify
    │   │   ├── chats.py                                    # /api/chats/* (list, establish, messages, delete)
    │   │   ├── contacts.py                                 # /api/contacts/* (request, incoming, outgoing, accept, reject)
    │   │   └── spa.py                                      # SPA fallback (/, /home, /contacts, /settings) & static file serving
    │   ├── utils/                                          # Backend helpers
    │   │   ├── auth.py                                     # JWT verification, @require_auth decorator, ECDSA signature verification
    │   │   ├── cleanup.py                                  # Periodic cleanup of expired nonces and old messages
    │   │   └── helpers.py                                  # Chat ID helpers and chat establishment logic
    │   └── ws/                                             # WebSocket layer
    │       ├── handlers.py                                 # /ws connection loop, DH handshake relay, live messaging & typing
    │       └── presence.py                                 # In-memory active WebSocket connection map
    └── src/                                                # Modular client web application (Vanilla SPA)
        ├── html/                                           # App shell and plain static route pages
        │   ├── index.html                                  # Persistent app shell (head, navbar, overlays, mount points)
        │   └── pages/
        │       ├── landing.html                            # Route: /          (Sign Up / Import Seed)
        │       ├── home.html                               # Route: /home      (Welcome & overview cards)
        │       ├── contacts.html                           # Route: /contacts  (Contact string, Add Contact, Inbox & Requests)
        │       └── settings.html                           # Route: /settings  (Account backup, Auto-Delete, Theme, Identity Reset)
        ├── css/                                            # Modular stylesheets
        │   ├── base/
        │   │   ├── reset.css                               # Global resets, typography, .hidden, mobile notice
        │   │   └── theme.css                               # Light theme overrides
        │   ├── components/
        │   │   ├── boxes.css                               # Full-height container, card boxes, content views
        │   │   ├── buttons.css                             # Shared button styles and border glow effects
        │   │   ├── nav.css                                 # Navigation bar and title hover subtitle
        │   │   └── overlays.css                            # Connection-lost overlay
        │   └── pages/
        │       ├── landing.css                             # Landing page layout and hover text
        │       ├── home.css                                # Home hero and bottom-aligned 3-card row
        │       ├── contacts.css                            # Contacts grid, Inbox, chat messages, file uploads, requests
        │       └── settings.css                            # Settings grid and option buttons
        ├── js/                                             # Modular client-side JavaScript
        │   ├── core/
        │   │   ├── api.js                                  # REST client with automatic ECDSA challenge-response JWT auth
        │   │   ├── app.js                                  # Core app state, DH handshake orchestrator, messaging & account logic
        │   │   ├── crypto.js                               # Web Crypto API wrapper (ECDSA, ECDH, HKDF, AES-GCM, PBKDF2)
        │   │   ├── router.js                               # History API SPA router with static HTML template caching
        │   │   ├── storage.js                              # IndexedDB persistence layer and .nulla backup import/export
        │   │   └── ws.js                                   # Persistent WebSocket client with exponential backoff reconnection
        │   ├── shared/
        │   │   ├── nav.js                                  # Navbar route links, active state, title hover typing, logout
        │   │   └── ui.js                                   # Theme helper, typing animation, HTML escaping, file size formatting
        │   └── pages/
        │       ├── landing.js                              # Landing route controller
        │       ├── home.js                                 # Home route controller
        │       ├── contacts.js                             # Contacts, Inbox & Requests route controller
        │       └── settings.js                             # Settings route controller
        └── icons/                                          # Web branding assets
            ├── favicon.ico                                 # Browser tab favicon
            └── icon.png                                    # Touch icon
```

---

## Running Locally

```bash
cd project/backend
pip install -r requirements.txt
python -B app.py
```

Open `http://localhost:3000` in your browser.
