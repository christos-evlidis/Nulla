import json
import uuid
from datetime import datetime, timezone
from flask import request

from db import get_db
from utils.auth import verify_jwt_token
from utils.helpers import CHAT_ID_SEP, get_chat_id_from_users
from ws.presence import active_connections, is_user_online, send_to_user


def register_ws(sock):
    @sock.route('/ws')
    def ws_handler(ws):
        token = request.args.get('token')
        if not token:
            ws.send(json.dumps({'type': 'error', 'message': 'No token provided'}))
            return

        payload = verify_jwt_token(token)
        if not payload:
            ws.send(json.dumps({'type': 'error', 'message': 'Invalid token'}))
            return

        userId = payload.get('userId')
        active_connections[userId] = ws

        ws.send(json.dumps({'type': 'connected', 'userId': userId}))

        try:
            while True:
                message = ws.receive()
                if not message:
                    break

                try:
                    data = json.loads(message)
                    message_type = data.get('type')

                    if message_type == 'contact_request':
                        _handle_contact_request(ws, userId, data)
                    elif message_type == 'contact_request_response':
                        _handle_contact_request_response(ws, userId, data)
                    elif message_type == 'dh_init':
                        _handle_dh_init(ws, userId, data)
                    elif message_type == 'dh_response':
                        _handle_dh_response(ws, userId, data)
                    elif message_type == 'dh_finish':
                        _handle_dh_finish(ws, userId, data)
                    elif message_type == 'send_message':
                        _handle_send_message(ws, userId, data)
                    elif message_type == 'typing':
                        _handle_typing(ws, userId, data)
                    else:
                        ws.send(json.dumps({'error': 'Unknown message type'}))
                except json.JSONDecodeError:
                    ws.send(json.dumps({'error': 'Invalid JSON'}))
                except Exception as e:
                    ws.send(json.dumps({'error': str(e)}))
        except Exception:
            pass
        finally:
            if userId in active_connections:
                del active_connections[userId]


def _handle_contact_request(ws, fromUserId, data):
    toUserId = data.get('toUserId')
    if not toUserId:
        ws.send(json.dumps({'type': 'error', 'message': 'Missing toUserId'}))
        return

    if fromUserId == toUserId:
        ws.send(json.dumps({'type': 'error', 'message': 'Cannot send request to yourself'}))
        return

    with get_db() as conn:
        if not conn.execute('SELECT userId FROM users WHERE userId = ?', (toUserId,)).fetchone():
            ws.send(json.dumps({'type': 'error', 'message': 'User not found'}))
            return

        existing = conn.execute(
            "SELECT requestId FROM contact_requests WHERE fromUserId = ? AND toUserId = ? AND status IN ('pending', 'accepted')",
            (fromUserId, toUserId)
        ).fetchone()
        if existing:
            ws.send(json.dumps({'type': 'error', 'message': 'Request already exists'}))
            return

        userA, userB = sorted([fromUserId, toUserId])
        chatId = f"{userA}{CHAT_ID_SEP}{userB}"
        if conn.execute('SELECT chatId FROM chats WHERE chatId = ?', (chatId,)).fetchone():
            ws.send(json.dumps({'type': 'error', 'message': 'Chat already exists with this user'}))
            return

        reverse_request = conn.execute(
            "SELECT requestId FROM contact_requests WHERE fromUserId = ? AND toUserId = ? AND status = 'pending'",
            (toUserId, fromUserId)
        ).fetchone()

        request_id = str(uuid.uuid4())
        conn.execute(
            "INSERT INTO contact_requests (requestId, fromUserId, toUserId, status, createdAt) VALUES (?, ?, ?, 'pending', ?)",
            (request_id, fromUserId, toUserId, datetime.now(timezone.utc).isoformat())
        )

    if reverse_request:
        chatId = get_chat_id_from_users(fromUserId, toUserId)
        if toUserId in active_connections:
            active_connections[toUserId].send(json.dumps({
                'type': 'contact_request_accepted',
                'chatId': chatId,
                'requestId': reverse_request['requestId'],
                'reverseRequestId': request_id,
                'initiator': fromUserId,
                'message': 'Mutual request detected - initiate key exchange'
            }))
        ws.send(json.dumps({
            'type': 'contact_request_accepted',
            'chatId': chatId,
            'requestId': request_id,
            'reverseRequestId': reverse_request['requestId'],
            'initiator': fromUserId,
            'message': 'Mutual request detected - initiate key exchange'
        }))
        return

    if toUserId in active_connections:
        active_connections[toUserId].send(json.dumps({
            'type': 'contact_request',
            'requestId': request_id,
            'fromUserId': fromUserId
        }))

    ws.send(json.dumps({
        'type': 'contact_request_sent',
        'requestId': request_id
    }))


def _handle_contact_request_response(ws, userId, data):
    requestId = data.get('requestId')
    action = data.get('action')

    if not requestId or action not in ['accept', 'reject']:
        ws.send(json.dumps({'type': 'error', 'message': 'Invalid request'}))
        return

    with get_db() as conn:
        contact_request = conn.execute(
            "SELECT * FROM contact_requests WHERE requestId = ? AND toUserId = ? AND status = 'pending'",
            (requestId, userId)
        ).fetchone()
        if not contact_request:
            ws.send(json.dumps({'type': 'error', 'message': 'Request not found'}))
            return

        fromUserId = contact_request['fromUserId']
        if action == 'accept':
            reverse_request = conn.execute(
                "SELECT requestId FROM contact_requests WHERE fromUserId = ? AND toUserId = ? AND status = 'pending'",
                (userId, fromUserId)
            ).fetchone()
        else:
            conn.execute(
                "UPDATE contact_requests SET status = 'rejected', respondedAt = ? WHERE requestId = ?",
                (datetime.now(timezone.utc).isoformat(), requestId)
            )
            reverse_request = None

    if action == 'accept':
        if not is_user_online(fromUserId):
            ws.send(json.dumps({
                'type': 'error',
                'message': 'Other user is not online. Key exchange requires both users to be connected.'
            }))
            return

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
            ws.send(json.dumps({
                'type': 'contact_request_accepted',
                'chatId': chatId,
                'initiator': True,
                'requestId': requestId,
                'reverseRequestId': reverse_request['requestId'],
                'message': 'Mutual request detected - initiate key exchange'
            }))
        else:
            send_to_user(fromUserId, {
                'type': 'contact_request_accepted',
                'chatId': chatId,
                'initiator': userId,
                'requestId': requestId
            })
            ws.send(json.dumps({
                'type': 'contact_request_accepted',
                'chatId': chatId,
                'initiator': True,
                'requestId': requestId,
                'message': 'Contact request accepted. Initiate key exchange.'
            }))
    else:
        send_to_user(fromUserId, {
            'type': 'contact_request_rejected',
            'requestId': requestId
        })
        ws.send(json.dumps({
            'type': 'contact_request_rejected',
            'requestId': requestId
        }))


def _handle_dh_init(ws, fromUserId, data):
    chatId = data.get('chatId')
    toUserId = data.get('toUserId')
    dhPublicKeyJwk = data.get('dhPublicKeyJwk')
    nonce = data.get('nonce')
    signature = data.get('signature')

    if not all([chatId, toUserId, dhPublicKeyJwk, nonce, signature]):
        ws.send(json.dumps({'type': 'error', 'message': 'Missing required fields in dh_init'}))
        return

    if chatId != get_chat_id_from_users(fromUserId, toUserId):
        ws.send(json.dumps({'type': 'error', 'message': 'Invalid chatId - does not match user IDs'}))
        return

    if fromUserId == toUserId:
        ws.send(json.dumps({'type': 'error', 'message': 'Cannot send to yourself'}))
        return

    with get_db() as conn:
        sender = conn.execute('SELECT signPublicKeyJwk FROM users WHERE userId = ?', (fromUserId,)).fetchone()
    if not sender:
        ws.send(json.dumps({'type': 'error', 'message': 'Sender not found'}))
        return

    if toUserId in active_connections:
        forward_msg = {
            'type': 'dh_init',
            'chatId': chatId,
            'fromUserId': fromUserId,
            'dhPublicKeyJwk': dhPublicKeyJwk,
            'nonce': nonce,
            'signature': signature,
            'signPublicKeyJwk': sender['signPublicKeyJwk']
        }
        if 'version' in data:
            forward_msg['version'] = data['version']
        active_connections[toUserId].send(json.dumps(forward_msg))
    else:
        ws.send(json.dumps({'type': 'error', 'message': 'Recipient not connected'}))
        return

    ws.send(json.dumps({'type': 'dh_init_sent', 'chatId': chatId}))


def _handle_dh_response(ws, fromUserId, data):
    chatId = data.get('chatId')
    toUserId = data.get('toUserId')
    dhPublicKeyJwk = data.get('dhPublicKeyJwk')
    nonce = data.get('nonce')
    signature = data.get('signature')

    if not all([chatId, toUserId, dhPublicKeyJwk, nonce, signature]):
        ws.send(json.dumps({'type': 'error', 'message': 'Missing required fields in dh_response'}))
        return

    if chatId != get_chat_id_from_users(fromUserId, toUserId):
        ws.send(json.dumps({'type': 'error', 'message': 'Invalid chatId - does not match user IDs'}))
        return

    if fromUserId == toUserId:
        ws.send(json.dumps({'type': 'error', 'message': 'Cannot send to yourself'}))
        return

    with get_db() as conn:
        sender = conn.execute('SELECT signPublicKeyJwk FROM users WHERE userId = ?', (fromUserId,)).fetchone()
    if not sender:
        ws.send(json.dumps({'type': 'error', 'message': 'Sender not found'}))
        return

    if toUserId in active_connections:
        forward_msg = {
            'type': 'dh_response',
            'chatId': chatId,
            'fromUserId': fromUserId,
            'dhPublicKeyJwk': dhPublicKeyJwk,
            'nonce': nonce,
            'signature': signature,
            'signPublicKeyJwk': sender['signPublicKeyJwk']
        }
        if 'version' in data:
            forward_msg['version'] = data['version']
        active_connections[toUserId].send(json.dumps(forward_msg))
    else:
        ws.send(json.dumps({'type': 'error', 'message': 'Recipient not connected'}))
        return

    ws.send(json.dumps({'type': 'dh_response_sent', 'chatId': chatId}))


def _handle_dh_finish(ws, fromUserId, data):
    chatId = data.get('chatId')
    toUserId = data.get('toUserId')
    encryptedFinish = data.get('encryptedFinish')

    if not chatId or not toUserId or not encryptedFinish:
        ws.send(json.dumps({'type': 'error', 'message': 'Missing required fields in dh_finish'}))
        return

    if chatId != get_chat_id_from_users(fromUserId, toUserId):
        ws.send(json.dumps({'type': 'error', 'message': 'Invalid chatId - does not match user IDs'}))
        return

    if fromUserId == toUserId:
        ws.send(json.dumps({'type': 'error', 'message': 'Cannot send to yourself'}))
        return

    if toUserId in active_connections:
        active_connections[toUserId].send(json.dumps({
            'type': 'dh_finish',
            'chatId': chatId,
            'fromUserId': fromUserId,
            'encryptedFinish': encryptedFinish
        }))
    else:
        ws.send(json.dumps({'type': 'error', 'message': 'Recipient not connected'}))
        return

    ws.send(json.dumps({'type': 'dh_finish_sent', 'chatId': chatId}))


def _handle_send_message(ws, userId, data):
    chatId = data.get('chatId')
    encryptedMessage = data.get('encryptedMessage')
    sessionId = data.get('sessionId')

    if not chatId or not encryptedMessage:
        ws.send(json.dumps({'type': 'error', 'message': 'Missing chatId or encryptedMessage'}))
        return

    if not sessionId:
        ws.send(json.dumps({'type': 'error', 'message': 'Missing sessionId'}))
        return

    with get_db() as conn:
        chat = conn.execute('SELECT userA, userB FROM chats WHERE chatId = ?', (chatId,)).fetchone()
        if not chat or (chat['userA'] != userId and chat['userB'] != userId):
            ws.send(json.dumps({'type': 'error', 'message': 'Chat not found or access denied'}))
            return

        recipientId = chat['userB'] if chat['userA'] == userId else chat['userA']
        isFile = 1 if data.get('isFile', False) else 0
        encryptedMetadata = data.get('encryptedMetadata')
        msgId = str(uuid.uuid4())
        timestamp_iso = datetime.now(timezone.utc).isoformat()
        ciphertext = encryptedMessage.get('ciphertext', '')
        iv = encryptedMessage.get('iv', '')
        ciphertext_len = len(ciphertext) if ciphertext else None

        try:
            conn.execute(
                """INSERT INTO messages
                   (msgId, chatId, sessionId, senderId, timestamp, ciphertext, iv, ciphertext_len, isFile, encryptedMetadata, encryptedMetadataIv)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    msgId,
                    chatId,
                    sessionId,
                    userId,
                    timestamp_iso,
                    ciphertext,
                    iv,
                    ciphertext_len,
                    isFile,
                    encryptedMetadata.get('ciphertext', '') if encryptedMetadata else None,
                    encryptedMetadata.get('iv', '') if encryptedMetadata else None,
                )
            )
        except Exception as e:
            ws.send(json.dumps({'type': 'error', 'message': f'Failed to store message: {str(e)}'}))
            return

    if recipientId in active_connections:
        message_data = {
            'type': 'new_message',
            'chatId': chatId,
            'msgId': msgId,
            'sessionId': sessionId,
            'fromUserId': userId,
            'encryptedMessage': encryptedMessage,
            'timestamp': timestamp_iso
        }
        if data.get('isFile'):
            message_data['isFile'] = True
            if data.get('encryptedMetadata'):
                message_data['encryptedMetadata'] = data.get('encryptedMetadata')
        active_connections[recipientId].send(json.dumps(message_data))

    ws.send(json.dumps({'type': 'message_sent', 'chatId': chatId, 'msgId': msgId}))


def _handle_typing(ws, userId, data):
    chatId = data.get('chatId')
    if not chatId:
        ws.send(json.dumps({'type': 'error', 'message': 'Missing chatId'}))
        return

    with get_db() as conn:
        chat = conn.execute('SELECT userA, userB FROM chats WHERE chatId = ?', (chatId,)).fetchone()
    if not chat or (chat['userA'] != userId and chat['userB'] != userId):
        ws.send(json.dumps({'type': 'error', 'message': 'Chat not found or access denied'}))
        return

    recipientId = chat['userB'] if chat['userA'] == userId else chat['userA']
    if recipientId in active_connections:
        active_connections[recipientId].send(json.dumps({
            'type': 'typing',
            'chatId': chatId,
            'fromUserId': userId
        }))
