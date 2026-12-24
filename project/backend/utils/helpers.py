from datetime import datetime, timezone

from db import get_db

CHAT_ID_SEP = '::'


def create_chat_and_delete_requests(userA, userB, request1_id=None, request2_id=None):
    sorted_users = sorted([userA, userB])
    chatId = f"{sorted_users[0]}{CHAT_ID_SEP}{sorted_users[1]}"
    now_iso = datetime.now(timezone.utc).isoformat()

    try:
        with get_db() as conn:
            conn.execute(
                'INSERT OR IGNORE INTO chats (chatId, userA, userB, createdAt) VALUES (?, ?, ?, ?)',
                (chatId, sorted_users[0], sorted_users[1], now_iso)
            )
            if request1_id:
                conn.execute('DELETE FROM contact_requests WHERE requestId = ?', (request1_id,))
            if request2_id:
                conn.execute('DELETE FROM contact_requests WHERE requestId = ?', (request2_id,))
        return chatId
    except Exception:
        return None


def get_chat_id_from_users(userA, userB):
    sorted_users = sorted([userA, userB])
    return f"{sorted_users[0]}{CHAT_ID_SEP}{sorted_users[1]}"


def get_other_user_from_chat_id(chat_id, current_user_id):
    """Parse chatId (userA::userB or legacy userA_userB) and return the other user, or None if invalid."""
    if not chat_id:
        return None
    sep = CHAT_ID_SEP if CHAT_ID_SEP in chat_id else '_'
    parts = chat_id.split(sep)
    for p in parts:
        if p == current_user_id:
            continue
        if p:
            return p
    return None
