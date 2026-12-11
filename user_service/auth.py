from functools import wraps

from flask import jsonify
from flask_jwt_extended import JWTManager, get_jwt, verify_jwt_in_request
from passlib.hash import argon2

jwt = JWTManager()

def hash_password(password: str) -> str:
    return argon2.hash(password)

def verify_password(password: str, hashed: str) -> bool:
    return argon2.verify(password, hashed)

def roles_required(*required_roles: str):
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            verify_jwt_in_request()
            claims = get_jwt()
            user_roles = claims.get("roles", [])
            if not any(role in user_roles for role in required_roles):
                return jsonify(
                    {
                        "error": "forbidden",
                        "message": "Access denied: insufficient privileges",
                    }
                ), 403
            return fn(*args, **kwargs)

        return wrapper

    return decorator

def register_jwt_callbacks(jwt_manager: JWTManager) -> None:
    @jwt_manager.unauthorized_loader
    def missing_token_callback(error: str):
        return jsonify({"error": "unauthorized", "message": error}), 401

    @jwt_manager.invalid_token_loader
    def invalid_token_callback(error: str):
        return jsonify({"error": "unauthorized", "message": error}), 401

    @jwt_manager.expired_token_loader
    def expired_token_callback(jwt_header, jwt_payload):
        return jsonify({"error": "unauthorized", "message": "Token has expired"}), 401