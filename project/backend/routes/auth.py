import json
import secrets
import time
from datetime import datetime, timezone
from flask import Blueprint, request, jsonify
import jwt

from config import SECRET_KEY, JWT_ALGORITHM, TOKEN_EXPIRY
from db import get_db
from utils.auth import verify_signature
from utils.cleanup import cleanup_old_nonces

auth_bp = Blueprint('auth', __name__)


@auth_bp.route('/api/register', methods=['POST', 'OPTIONS'])
def register():
    if request.method == 'OPTIONS':
        return '', 200

    try:
        data = request.get_json()
        if not data or 'userId' not in data:
            return jsonify({'error': 'Missing userId'}), 400

        if 'signPublicKeyJwk' not in data or 'dhPublicKeyJwk' not in data:
            return jsonify({'error': 'Missing public keys'}), 400

        userId = data['userId']
        sign_jwk = json.dumps(data['signPublicKeyJwk'])
        dh_jwk = json.dumps(data['dhPublicKeyJwk'])

        with get_db() as conn:
            existing = conn.execute('SELECT userId FROM users WHERE userId = ?', (userId,)).fetchone()
            if existing:
                conn.execute(
                    'UPDATE users SET signPublicKeyJwk = ?, dhPublicKeyJwk = ? WHERE userId = ?',
                    (sign_jwk, dh_jwk, userId)
                )
                return jsonify({'ok': True, 'message': 'Account updated'})

            conn.execute(
                'INSERT INTO users (userId, signPublicKeyJwk, dhPublicKeyJwk, createdAt) VALUES (?, ?, ?, ?)',
                (userId, sign_jwk, dh_jwk, datetime.now(timezone.utc).isoformat())
            )

        return jsonify({'ok': True, 'message': 'Account created'})
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@auth_bp.route('/api/auth/challenge', methods=['POST', 'OPTIONS'])
def auth_challenge():
    if request.method == 'OPTIONS':
        return '', 200

    try:
        data = request.get_json()
        userId = data.get('userId')
        if not userId:
            return jsonify({'error': 'Missing userId'}), 400

        with get_db() as conn:
            user = conn.execute('SELECT userId FROM users WHERE userId = ?', (userId,)).fetchone()
            if not user:
                return jsonify({'error': 'User not found'}), 404

            cleanup_old_nonces()

            nonce = secrets.token_urlsafe(32)
            created_at_ms = int(time.time() * 1000)
            expires_at_ms = created_at_ms + (30 * 60 * 1000)

            conn.execute(
                'INSERT INTO nonces (nonce, userId, expiresAt, createdAt) VALUES (?, ?, ?, ?)',
                (nonce, userId, expires_at_ms, created_at_ms)
            )

        return jsonify({'nonce': nonce})
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@auth_bp.route('/api/auth/verify', methods=['POST', 'OPTIONS'])
def auth_verify():
    if request.method == 'OPTIONS':
        return '', 200

    try:
        data = request.get_json()
        userId = data.get('userId')
        nonce = data.get('nonce')
        signature = data.get('signature')

        if not all([userId, nonce, signature]):
            return jsonify({'error': 'Missing required fields'}), 400

        with get_db() as conn:
            nonce_record = conn.execute('SELECT * FROM nonces WHERE nonce = ?', (nonce,)).fetchone()
            if not nonce_record:
                return jsonify({'error': 'Invalid or expired challenge'}), 400

            if nonce_record['userId'] != userId:
                return jsonify({'error': 'Challenge userId mismatch'}), 400

            now_ms = int(time.time() * 1000)
            if nonce_record['expiresAt'] < now_ms:
                conn.execute('DELETE FROM nonces WHERE nonce = ?', (nonce,))
                return jsonify({'error': 'Challenge expired'}), 400

            user = conn.execute('SELECT signPublicKeyJwk FROM users WHERE userId = ?', (userId,)).fetchone()
            if not user:
                return jsonify({'error': 'User not found'}), 404

            signPublicKeyJwk = json.loads(user['signPublicKeyJwk'])
            if not verify_signature(signPublicKeyJwk, nonce, signature):
                return jsonify({'error': 'Invalid signature'}), 401

            conn.execute('DELETE FROM nonces WHERE nonce = ?', (nonce,))

        token = jwt.encode(
            {
                'userId': userId,
                'exp': datetime.now(timezone.utc) + TOKEN_EXPIRY
            },
            SECRET_KEY,
            algorithm=JWT_ALGORITHM
        )
        return jsonify({'token': token})
    except Exception as e:
        return jsonify({'error': str(e)}), 500
