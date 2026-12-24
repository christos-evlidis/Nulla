import json
from flask import Blueprint, request, jsonify

from db import get_db
from utils.auth import require_auth
from ws.presence import active_connections

account_bp = Blueprint('account', __name__)


@account_bp.route('/api/account/delete', methods=['DELETE'])
@require_auth
def delete_account():
    try:
        userId = request.user_id

        with get_db() as conn:
            chats = conn.execute(
                'SELECT userA, userB FROM chats WHERE userA = ? OR userB = ?',
                (userId, userId)
            ).fetchall()

            other_user_ids = {
                (chat['userB'] if chat['userA'] == userId else chat['userA'])
                for chat in chats
            }

            conn.execute('DELETE FROM contact_requests WHERE fromUserId = ? OR toUserId = ?', (userId, userId))
            conn.execute('DELETE FROM chats WHERE userA = ? OR userB = ?', (userId, userId))
            conn.execute('DELETE FROM nonces WHERE userId = ?', (userId,))
            conn.execute('DELETE FROM users WHERE userId = ?', (userId,))

        for other_user_id in other_user_ids:
            if other_user_id in active_connections:
                try:
                    active_connections[other_user_id].send(json.dumps({
                        'type': 'user_deleted',
                        'deletedUserId': userId
                    }))
                except Exception:
                    pass

        if userId in active_connections:
            try:
                active_connections[userId].close()
            except Exception:
                pass
            del active_connections[userId]

        return jsonify({
            'ok': True,
            'message': 'Account and all associated data deleted successfully'
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500
