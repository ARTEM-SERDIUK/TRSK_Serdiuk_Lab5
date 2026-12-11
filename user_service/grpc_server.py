import os
from concurrent import futures

import auth_pb2
import auth_pb2_grpc
import grpc
from flask_jwt_extended import decode_token
from interceptors import RBACServerInterceptor
from models import UserModel, db


class AuthServicer(auth_pb2_grpc.AuthServiceServicer):
    def __init__(self, app):
        self.app = app

    def ValidateToken(self, request, context):
        token = request.token.removeprefix("Bearer ").strip()
        if not token:
            return auth_pb2.ValidateTokenResponse(is_valid=False, user_id="", roles=[])

        try:
            with self.app.app_context():
                claims = decode_token(token)
                user_id = str(claims.get("sub", ""))
                roles = list(claims.get("roles", []))
                user = db.session.get(UserModel, int(user_id)) if user_id.isdigit() else None
                if not user:
                    return auth_pb2.ValidateTokenResponse(is_valid=False, user_id="", roles=[])
                return auth_pb2.ValidateTokenResponse(
                    is_valid=True,
                    user_id=str(user.id),
                    roles=[user.role] if user.role not in roles else roles,
                )
        except Exception:
            return auth_pb2.ValidateTokenResponse(is_valid=False, user_id="", roles=[])

    def ValidateUser(self, request, context):
        with self.app.app_context():
            user = db.session.get(UserModel, request.user_id)
            if not user:
                return auth_pb2.ValidateUserResponse(exists=False, role="")
            return auth_pb2.ValidateUserResponse(exists=True, role=user.role)

def start_grpc_server(app, port: int | None = None):
    grpc_port = port or int(os.getenv("GRPC_PORT", "50051"))
    method_roles_map = {
        "/auth.AuthService/ValidateUser": ["user", "auditor", "admin"],
    }
    interceptor = RBACServerInterceptor(app, method_roles_map)
    server = grpc.server(
        futures.ThreadPoolExecutor(max_workers=10),
        interceptors=[interceptor],
    )
    auth_pb2_grpc.add_AuthServiceServicer_to_server(AuthServicer(app), server)
    server.add_insecure_port(f"0.0.0.0:{grpc_port}")
    server.start()
    return server

def start_grpc_in_background(app):
    app.extensions["grpc_server"] = start_grpc_server(app)
