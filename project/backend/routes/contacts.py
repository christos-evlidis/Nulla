import uuid
from datetime import datetime, timezone
from flask import Blueprint, request, jsonify

from db import get_db
from utils.auth import require_auth
from utils.helpers import CHAT_ID_SEP, create_chat_and_delete_requests, get_chat_id_from_users
from ws.presence import is_user_online, send_to_user

contacts_bp = Blueprint('contacts', __name__)


@contacts_bp.route('/api/contacts/request', methods=['POST'])
@require_auth
def send_contact_request():
    try:
        data = request.get_json()
        toUserId = data.get('toUserId')
        if not toUserId:
            return jsonify({'error': 'Missing toUserId'}), 400

        fromUserId = request.user_id
        if fromUserId == toUserId:
            return jsonify({'error': 'Cannot send request to yourself'}), 400

        with get_db() as conn:
            if not conn.execute('SELECT userId FROM users WHERE userId = ?', (toUserId,)).fetchone():
                return jsonify({'error': 'User not found'}), 404

            existing = conn.execute(
                "SELECT requestId FROM contact_requests WHERE fromUserId = ? AND toUserId = ? AND status IN ('pending', 'accepted')",
                (fromUserId, toUserId)
            ).fetchone()
            if existing:
                return jsonify({'error': 'Request already exists'}), 400

            userA, userB = sorted([fromUserId, toUserId])
            chatId = f"{userA}{CHAT_ID_SEP}{userB}"
            if conn.execute('SELECT chatId FROM chats WHERE chatId = ?', (chatId,)).fetchone():
                return jsonify({'error': 'Chat already exists with this user'}), 400

            reverse_request = conn.execute(
                "SELECT requestId FROM contact_requests WHERE fromUserId = ? AND toUserId = ? AND status = 'pending'",
                (toUserId, fromUserId)
            ).fetchone()

            if reverse_request:
                chatId = create_chat_and_delete_requests(fromUserId, toUserId, reverse_request['requestId'])
                return jsonify({
                    'ok': True,
                    'chatId': chatId,
                    'message': 'Mutual request detected - chat created automatically'
                })

            request_id = str(uuid.uuid4())
            conn.execute(
                "INSERT INTO contact_requests (requestId, fromUserId, toUserId, status, createdAt) VALUES (?, ?, ?, 'pending', ?)",
                (request_id, fromUserId, toUserId, datetime.now(timezone.utc).isoformat())
            )

        return jsonify({
            'ok': True,
            'requestId': request_id,
            'message': 'Contact request sent'
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@contacts_bp.route('/api/contacts/requests/incoming', methods=['GET'])
@require_auth
def get_incoming_requests():
    try:
        with get_db() as conn:
            rows = conn.execute(
                "SELECT * FROM contact_requests WHERE toUserId = ? AND status = 'pending' ORDER BY createdAt DESC",
                (request.user_id,)
            ).fetchall()

        return jsonify([{
            'id': row['requestId'],
            'fromUserId': row['fromUserId'],
            'toUserId': row['toUserId'],
            'status': row['status'],
            'timestamp': row['createdAt']
        } for row in rows])
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@contacts_bp.route('/api/contacts/requests/outgoing', methods=['GET'])
@require_auth
def get_outgoing_requests():
    try:
        with get_db() as conn:
            rows = conn.execute(
                "SELECT * FROM contact_requests WHERE fromUserId = ? AND status = 'pending' ORDER BY createdAt DESC",
                (request.user_id,)
            ).fetchall()

        return jsonify([{
            'id': row['requestId'],
            'fromUserId': row['fromUserId'],
            'toUserId': row['toUserId'],
            'status': row['status'],
            'timestamp': row['createdAt']
        } for row in rows])
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@contacts_bp.route('/api/contacts/requests/<requestId>/accept', methods=['POST'])
@require_auth
def accept_contact_request(requestId):
    try:
        userId = request.user_id
        with get_db() as conn:
            contact_request = conn.execute(
                "SELECT * FROM contact_requests WHERE requestId = ? AND toUserId = ? AND status = 'pending'",
                (requestId, userId)
            ).fetchone()
            if not contact_request:
                return jsonify({'error': 'Request not found'}), 404

            fromUserId = contact_request['fromUserId']
            reverse_request = conn.execute(
                "SELECT requestId FROM contact_requests WHERE fromUserId = ? AND toUserId = ? AND status = 'pending'",
                (userId, fromUserId)
            ).fetchone()

        if not is_user_online(fromUserId):
            return jsonify({'error': 'Other user is not online. Key exchange requires both users to be connected.'}), 400

        chatId = get_chat_id_from_users(fromUserId, userId)
        if reverse_request:
            send_to_user(fromUserId, {
                'type': 'contact_request_accepted',
                'chatId': chatId,
                'initiator': userId,
                'requestId': requestId,
                'reverseRequestId': reverse_request['requestId'],
                'message': 'Mutual request detected - initiate key exchange'
            })
            return jsonify({
                'ok': True,
                'chatId': chatId,
                'initiator': True,
                'requestId': requestId,
                'reverseRequestId': reverse_request['requestId'],
                'message': 'Mutual request detected - initiate key exchange'
            })

        send_to_user(fromUserId, {
            'type': 'contact_request_accepted',
            'chatId': chatId,
            'initiator': userId,
            'requestId': requestId
        })
        return jsonify({
            'ok': True,
            'chatId': chatId,
            'initiator': True,
            'requestId': requestId,
            'message': 'Contact request accepted. Initiate key exchange.'
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@contacts_bp.route('/api/contacts/requests/<requestId>/reject', methods=['POST'])
@require_auth
def reject_contact_request(requestId):
    try:
        with get_db() as conn:
            contact_request = conn.execute(
                "SELECT requestId FROM contact_requests WHERE requestId = ? AND toUserId = ? AND status = 'pending'",
                (requestId, request.user_id)
            ).fetchone()
            if not contact_request:
                return jsonify({'error': 'Request not found'}), 404

            conn.execute('DELETE FROM contact_requests WHERE requestId = ?', (requestId,))

        return jsonify({'ok': True, 'message': 'Contact request rejected and deleted'})
    except Exception as e:
        return jsonify({'error': str(e)}), 500
