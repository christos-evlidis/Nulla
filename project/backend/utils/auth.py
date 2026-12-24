import base64
from flask import request, jsonify
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
import jwt

from config import SECRET_KEY, JWT_ALGORITHM


def verify_jwt_token(token):
    try:
        return jwt.decode(token, SECRET_KEY, algorithms=[JWT_ALGORITHM])
    except (jwt.ExpiredSignatureError, jwt.InvalidTokenError):
        return None


def require_auth(f):
    def wrapper(*args, **kwargs):
        auth_header = request.headers.get('Authorization')
        if not auth_header or not auth_header.startswith('Bearer '):
            return jsonify({'error': 'Missing or invalid authorization header'}), 401

        token = auth_header.split(' ')[1]
        payload = verify_jwt_token(token)
        if not payload:
            return jsonify({'error': 'Invalid or expired token'}), 401

        request.user_id = payload.get('userId')
        return f(*args, **kwargs)

    wrapper.__name__ = f.__name__
    return wrapper


def verify_signature(publicKeyJwk, data, signature_b64):
    try:
        padding = len(signature_b64) % 4
        if padding:
            signature_b64 += '=' * (4 - padding)

        signature_bytes = base64.urlsafe_b64decode(signature_b64)

        if len(signature_bytes) == 64:
            r = int.from_bytes(signature_bytes[:32], 'big')
            s = int.from_bytes(signature_bytes[32:], 'big')
            signature_der = encode_dss_signature(r, s)
        else:
            signature_der = signature_bytes

        x_bytes = base64.urlsafe_b64decode(publicKeyJwk['x'] + '==')
        y_bytes = base64.urlsafe_b64decode(publicKeyJwk['y'] + '==')

        public_key = ec.EllipticCurvePublicKey.from_encoded_point(
            ec.SECP256R1(),
            bytes([0x04]) + x_bytes + y_bytes
        )

        public_key.verify(
            signature_der,
            data.encode('utf-8'),
            ec.ECDSA(hashes.SHA256())
        )
        return True
    except Exception:
        return False
