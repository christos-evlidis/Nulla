import os
from flask import Blueprint, jsonify, send_from_directory

from config import FRONTEND_DIR

spa_bp = Blueprint('spa', __name__)

SPA_ROUTES = ['/', '/home', '/contacts', '/settings']


@spa_bp.route('/', methods=['GET'])
@spa_bp.route('/home', methods=['GET'])
@spa_bp.route('/contacts', methods=['GET'])
@spa_bp.route('/settings', methods=['GET'])
def index():
    return send_from_directory(os.path.join(FRONTEND_DIR, 'html'), 'index.html')


@spa_bp.route('/favicon.ico', methods=['GET'])
def favicon():
    return send_from_directory(os.path.join(FRONTEND_DIR, 'icons'), 'favicon.ico')


@spa_bp.route('/<path:path>', methods=['GET'])
def serve_static(path):
    if path.startswith('api/') or path.startswith('ws'):
        return jsonify({'error': 'Not found'}), 404

    if '..' in path or path.startswith('/'):
        return jsonify({'error': 'Invalid path'}), 400

    return send_from_directory(FRONTEND_DIR, path)
