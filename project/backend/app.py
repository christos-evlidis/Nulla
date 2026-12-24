# Gevent must be patched first so one worker can handle WebSockets + HTTP concurrently
from gevent import monkey
monkey.patch_all()

import os
from flask import Flask
from flask_cors import CORS

from config import SECRET_KEY
from db import init_db
from extensions import sock
from routes.auth import auth_bp
from routes.contacts import contacts_bp
from routes.chats import chats_bp
from routes.account import account_bp
from routes.spa import spa_bp
from ws.handlers import register_ws
from utils.cleanup import cleanup_old_messages, cleanup_old_nonces

app = Flask(__name__)
CORS(
    app,
    resources={
        r"/api/*": {
            "origins": "*",
            "methods": ["GET", "POST", "PUT", "DELETE", "OPTIONS"],
            "allow_headers": ["Content-Type", "Authorization"],
        }
    },
)

app.config['SECRET_KEY'] = SECRET_KEY

sock.init_app(app)

app.register_blueprint(auth_bp)
app.register_blueprint(contacts_bp)
app.register_blueprint(chats_bp)
app.register_blueprint(account_bp)
app.register_blueprint(spa_bp)

register_ws(sock)

init_db()
cleanup_old_messages()
cleanup_old_nonces()

if __name__ == '__main__':
    host = os.environ.get('FLASK_HOST', '0.0.0.0')
    port = int(os.environ.get('PORT', os.environ.get('FLASK_PORT', '3000')))
    app.run(debug=False, host=host, port=port)
