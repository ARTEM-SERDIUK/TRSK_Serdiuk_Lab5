import os
from collections import namedtuple

import auth_pb2
import auth_pb2_grpc
import grpc

_ClientCallDetails = namedtuple(
    "_ClientCallDetails",
    ("method", "timeout", "metadata", "credentials", "wait_for_ready", "compression"),
)

class BearerTokenClientInterceptor(grpc.UnaryUnaryClientInterceptor):
    def __init__(self, token: str):
        self.token = token

    def intercept_unary_unary(self, continuation, client_call_details, request):
        metadata = list(client_call_details.metadata or [])
        if self.token:
            auth_value = (
                self.token if self.token.startswith("Bearer ") else f"Bearer {self.token}"
            )
            metadata.append(("authorization", auth_value))

        updated_details = _ClientCallDetails(
            method=client_call_details.method,
            timeout=client_call_details.timeout,
            metadata=metadata,
            credentials=client_call_details.credentials,
            wait_for_ready=client_call_details.wait_for_ready,
            compression=client_call_details.compression,
        )
        return continuation(updated_details, request)

class UserServiceClient:
    def __init__(self, target: str | None = None):
        self.target = target or os.getenv("USER_SERVICE_GRPC_TARGET", "localhost:50051")

    def _get_stub(self, token: str = ""):
        channel = grpc.insecure_channel(self.target)
        if token:
            channel = grpc.intercept_channel(channel, BearerTokenClientInterceptor(token))
        return channel, auth_pb2_grpc.AuthServiceStub(channel)

    def validate_token(self, token: str) -> dict:
        channel, stub = self._get_stub()
        try:
            response = stub.ValidateToken(
                auth_pb2.ValidateTokenRequest(token=token),
                timeout=5.0,
            )
            return {
                "is_valid": response.is_valid,
                "user_id": int(response.user_id) if response.user_id.isdigit() else None,
                "roles": list(response.roles),
            }
        finally:
            channel.close()

    def validate_user(self, user_id: int, token: str) -> dict:
        channel, stub = self._get_stub(token=token)
        try:
            response = stub.ValidateUser(
                auth_pb2.ValidateUserRequest(user_id=user_id),
                timeout=5.0,
            )
            return {"exists": response.exists, "role": response.role}
        except grpc.RpcError as exc:
            if exc.code() in (grpc.StatusCode.UNAUTHENTICATED, grpc.StatusCode.PERMISSION_DENIED):
                raise PermissionError(exc.details() or "Access denied by User Service") from exc
            raise RuntimeError(f"gRPC communication error: {exc.details()}") from exc
        finally:
            channel.close()