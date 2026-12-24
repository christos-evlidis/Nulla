import json
from flask import Blueprint, request, jsonify

from db import get_db
from utils.auth import require_auth
from utils.helpers import (
    create_chat_and_delete_requests,
    get_chat_id_from_users,
    get_other_user_from_chat_id,
)
from ws.presence import active_connections

chats_bp = Blueprint('chats', __name__)


@chats_bp.route('/api/chats', methods=['GET'])
@require_auth
def get_chats():
    try:
        userId = request.user_id
        with get_db() as conn:
            rows = conn.execute(
                'SELECT * FROM chats WHERE userA = ? OR userB = ? ORDER BY createdAt DESC',
                (userId, userId)
            ).fetchall()

        return jsonify([{
            'chatId': row['chatId'],
            'otherUserId': row['userB'] if row['userA'] == userId else row['userA'],
            'createdAt': row['createdAt']
        } for row in rows])
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@chats_bp.route('/api/chats/<chatId>/messages', methods=['GET'])
@require_auth
def get_chat_messages(chatId):
    try:
        userId = request.user_id
        with get_db() as conn:
            chat = conn.execute('SELECT * FROM chats WHERE chatId = ?', (chatId,)).fetchone()
            if not chat or (chat['userA'] != userId and chat['userB'] != userId):
                return jsonify({'error': 'Chat not found or access denied'}), 404

            after_msg_id = request.args.get('after', None)
            after_ts = None
            if after_msg_id:
                after_row = conn.execute('SELECT timestamp FROM messages WHERE msgId = ?', (after_msg_id,)).fetchone()
                if after_row:
                    after_ts = after_row['timestamp']

            if after_ts:
                rows = conn.execute(
                    'SELECT * FROM messages WHERE chatId = ? AND timestamp > ? ORDER BY timestamp DESC LIMIT 20',
                    (chatId, after_ts)
                ).fetchall()
            else:
                rows = conn.execute(
                    'SELECT * FROM messages WHERE chatId = ? ORDER BY timestamp DESC LIMIT 20',
                    (chatId,)
                ).fetchall()

        messages = list(reversed(rows))
        return jsonify({
            'messages': [{
                'msgId': msg['msgId'],
                'chatId': msg['chatId'],
                'sessionId': msg['sessionId'],
                'senderId': msg['senderId'],
                'timestamp': msg['timestamp'],
                'ciphertext': msg['ciphertext'],
                'iv': msg['iv'],
                'ciphertext_len': msg['ciphertext_len'],
                'isFile': bool(msg['isFile']),
                'encryptedMetadata': {
                    'ciphertext': msg['encryptedMetadata'],
                    'iv': msg['encryptedMetadataIv']
                } if msg['isFile'] and msg['encryptedMetadata'] else None
            } for msg in messages]
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@chats_bp.route('/api/chats/establish', methods=['POST'])
@require_auth
def establish_chat():
    try:
        data = request.get_json()
        chatId = data.get('chatId')
        requestId = data.get('requestId')
        reverseRequestId = data.get('reverseRequestId')

        if not chatId:
            return jsonify({'error': 'Missing chatId'}), 400

        userId = request.user_id
        otherUserId = None

        with get_db() as conn:
            if requestId:
                req1 = conn.execute('SELECT * FROM contact_requests WHERE requestId = ?', (requestId,)).fetchone()
                if req1:
                    otherUserId = req1['toUserId'] if req1['fromUserId'] == userId else req1['fromUserId']
            if not otherUserId and reverseRequestId:
                req2 = conn.execute('SELECT * FROM contact_requests WHERE requestId = ?', (reverseRequestId,)).fetchone()
                if req2:
                    otherUserId = req2['toUserId'] if req2['fromUserId'] == userId else req2['fromUserId']

            if not otherUserId:
                pending = conn.execute(
                    "SELECT * FROM contact_requests WHERE (fromUserId = ? OR toUserId = ?) AND status = 'pending' LIMIT 1",
                    (userId, userId)
                ).fetchone()
                if pending:
                    otherUserId = pending['toUserId'] if pending['fromUserId'] == userId else pending['fromUserId']

            if not otherUserId:
                otherUserId = get_other_user_from_chat_id(chatId, userId)
            if not otherUserId:
                return jsonify({'error': 'Could not determine other user from requests'}), 400

            if chatId != get_chat_id_from_users(userId, otherUserId):
                return jsonify({'error': 'Invalid chatId - does not match user IDs'}), 400

            req1_id = requestId
            if not req1_id:
                row = conn.execute(
                    "SELECT requestId FROM contact_requests WHERE ((fromUserId = ? AND toUserId = ?) OR (fromUserId = ? AND toUserId = ?)) AND status = 'pending' LIMIT 1",
                    (userId, otherUserId, otherUserId, userId)
                ).fetchone()
                if row:
                    req1_id = row['requestId']

        userA, userB = sorted([userId, otherUserId])
        create_chat_and_delete_requests(userA, userB, req1_id, reverseRequestId)
        return jsonify({'ok': True, 'chatId': chatId, 'message': 'Chat established'})
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@chats_bp.route('/api/chats/<chatId>', methods=['DELETE'])
@require_auth
def delete_chat(chatId):
    try:
        userId = request.user_id
        with get_db() as conn:
            chat = conn.execute('SELECT * FROM chats WHERE chatId = ?', (chatId,)).fetchone()
            if not chat:
                return jsonify({'error': 'Chat not found'}), 404

            if chat['userA'] != userId and chat['userB'] != userId:
                return jsonify({'error': 'Unauthorized'}), 403

            otherUserId = chat['userB'] if chat['userA'] == userId else chat['userA']
            conn.execute('DELETE FROM messages WHERE chatId = ?', (chatId,))
            conn.execute('DELETE FROM chats WHERE chatId = ?', (chatId,))

        if otherUserId in active_connections:
            try:
                active_connections[otherUserId].send(json.dumps({
                    'type': 'chat_deleted',
                    'chatId': chatId,
                    'deletedBy': userId
                }))
            except Exception:
                pass

        return jsonify({'ok': True, 'message': 'Chat deleted successfully'})
    except Exception as e:
        return jsonify({'error': str(e)}), 500
