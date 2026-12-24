import time
from datetime import datetime, timedelta, timezone

from db import get_db


def cleanup_old_messages():
    try:
        cutoff_date = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat()
        with get_db() as conn:
            cur = conn.execute('DELETE FROM messages WHERE timestamp < ?', (cutoff_date,))
            return cur.rowcount
    except Exception:
        return 0


def cleanup_old_nonces():
    try:
        cutoff_ms = int(time.time() * 1000) - (30 * 60 * 1000)
        with get_db() as conn:
            cur = conn.execute('DELETE FROM nonces WHERE expiresAt < ?', (cutoff_ms,))
            return cur.rowcount
    except Exception:
        return 0
