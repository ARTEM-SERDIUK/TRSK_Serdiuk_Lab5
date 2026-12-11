import grpc
from flask_jwt_extended import decode_token


def _abort_handler(code: grpc.StatusCode, details: str):
    def abort(request, context):
        context.abort(code, details)

    return grpc.unary_unary_rpc_method_handler(abort)

class RBACServerInterceptor(grpc.ServerInterceptor):
    def __init__(self, app, method_roles_map: dict[str, list[str]]):
        self.app = app
        self.method_roles_map = method_roles_map

    def intercept_service(self, continuation, handler_call_details):
        method = handler_call_details.method
        required_roles = self.method_roles_map.get(method, [])

        if required_roles:
            metadata = dict(handler_call_details.invocation_metadata or ())
            auth_header = metadata.get("authorization", "")
            token = auth_header.removeprefix("Bearer ").strip()

            if not token:
                return _abort_handler(
                    grpc.StatusCode.UNAUTHENTICATED,
                    "Missing authorization token in gRPC metadata",
                )

            try:
                with self.app.app_context():
                    claims = decode_token(token)
                user_roles = claims.get("roles", [])
            except Exception:
                return _abort_handler(
                    grpc.StatusCode.UNAUTHENTICATED,
                    "Invalid or expired JWT token",
                )

            if not any(role in user_roles for role in required_roles):
                return _abort_handler(
                    grpc.StatusCode.PERMISSION_DENIED,
                    "Access denied by gRPC RBAC Interceptor",
                )

        return continuation(handler_call_details)