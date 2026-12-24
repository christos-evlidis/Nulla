import sqlite3
from config import DB_PATH


def get_db():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute('PRAGMA foreign_keys = ON')
    return conn


def init_db():
    with get_db() as conn:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                userId TEXT PRIMARY KEY,
                signPublicKeyJwk TEXT NOT NULL,
                dhPublicKeyJwk TEXT NOT NULL,
                createdAt TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS contact_requests (
                requestId TEXT PRIMARY KEY,
                fromUserId TEXT NOT NULL,
                toUserId TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                createdAt TEXT NOT NULL,
                respondedAt TEXT,
                FOREIGN KEY (fromUserId) REFERENCES users(userId) ON DELETE CASCADE,
                FOREIGN KEY (toUserId) REFERENCES users(userId) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS chats (
                chatId TEXT PRIMARY KEY,
                userA TEXT NOT NULL,
                userB TEXT NOT NULL,
                createdAt TEXT NOT NULL,
                FOREIGN KEY (userA) REFERENCES users(userId) ON DELETE CASCADE,
                FOREIGN KEY (userB) REFERENCES users(userId) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS messages (
                msgId TEXT PRIMARY KEY,
                chatId TEXT NOT NULL,
                sessionId TEXT NOT NULL,
                senderId TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                ciphertext TEXT NOT NULL,
                iv TEXT NOT NULL,
                ciphertext_len INTEGER,
                isFile INTEGER NOT NULL DEFAULT 0,
                encryptedMetadata TEXT,
                encryptedMetadataIv TEXT,
                FOREIGN KEY (chatId) REFERENCES chats(chatId) ON DELETE CASCADE,
                FOREIGN KEY (senderId) REFERENCES users(userId) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_messages_chatId ON messages(chatId);
            CREATE INDEX IF NOT EXISTS idx_messages_sessionId ON messages(sessionId);
            CREATE INDEX IF NOT EXISTS idx_messages_timestamp ON messages(timestamp);

            CREATE TABLE IF NOT EXISTS nonces (
                nonce TEXT PRIMARY KEY,
                userId TEXT NOT NULL,
                expiresAt INTEGER NOT NULL,
                createdAt INTEGER NOT NULL,
                FOREIGN KEY (userId) REFERENCES users(userId) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_nonces_userId ON nonces(userId);
            CREATE INDEX IF NOT EXISTS idx_nonces_expiresAt ON nonces(expiresAt);
        """)
