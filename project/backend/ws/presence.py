import json

active_connections = {}


def is_user_online(user_id):
    return user_id in active_connections


def send_to_user(user_id, payload_dict):
    if user_id in active_connections:
        active_connections[user_id].send(json.dumps(payload_dict))
