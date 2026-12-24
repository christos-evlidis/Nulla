import os
import secrets
from datetime import timedelta

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.environ.get('DATA_DIR', os.path.join(BASE_DIR, 'dbs'))
os.makedirs(DATA_DIR, exist_ok=True)

DB_PATH = os.path.join(DATA_DIR, 'main.db')

SECRET_KEY = os.environ.get('SECRET_KEY', secrets.token_urlsafe(32))
JWT_ALGORITHM = 'HS256'
TOKEN_EXPIRY = timedelta(hours=24)

FRONTEND_DIR = os.path.abspath(os.path.join(BASE_DIR, '..', 'src'))
