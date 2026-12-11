import importlib.util
import os
import sys
from pathlib import Path

import grpc
import pytest

os.environ["START_GRPC_ON_INIT"] = "false"

ROOT_DIR = Path(__file__).resolve().parent.parent
USER_DIR = str(ROOT_DIR / "user_service")
EXPENSE_DIR = str(ROOT_DIR / "expense_service")

sys.path.insert(0, USER_DIR)
import auth_pb2
import auth_pb2_grpc
from app import create_app as create_user_app
from grpc_server import start_grpc_server
from models import UserModel
from models import db as user_db

for mod_name in ("app", "models", "schemas", "auth_pb2", "auth_pb2_grpc"):
    sys.modules.pop(mod_name, None)

sys.path.remove(USER_DIR)
sys.path.insert(0, EXPENSE_DIR)

def _load_expense_module():
    spec = importlib.util.spec_from_file_location(
        "expense_app_module", ROOT_DIR / "expense_service" / "app.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

expense_module = _load_expense_module()
create_expense_app = expense_module.create_app
expense_db = expense_module.db
CategoryModel = expense_module.CategoryModel
RecordModel = expense_module.RecordModel
UserServiceClient = expense_module.UserServiceClient

@pytest.fixture(scope="module")
def microservices_env():
    user_app = create_user_app(
        {
            "TESTING": True,
            "SQLALCHEMY_DATABASE_URI": os.getenv(
                "USER_TEST_DATABASE_URL", "sqlite:///:memory:"
            ),
            "JWT_SECRET_KEY": "test-lab5-secret-key",
        },
        start_grpc=False,
    )
    with user_app.app_context():
        user_db.create_all()

    grpc_server = start_grpc_server(user_app, port=50059)

    expense_app = create_expense_app(
        {
            "TESTING": True,
            "SQLALCHEMY_DATABASE_URI": os.getenv(
                "EXPENSE_TEST_DATABASE_URL", "sqlite:///:memory:"
            ),
        },
        grpc_client=UserServiceClient(target="localhost:50059"),
    )
    with expense_app.app_context():
        expense_db.create_all()

    yield {
        "user_app": user_app,
        "user_client": user_app.test_client(),
        "expense_app": expense_app,
        "expense_client": expense_app.test_client(),
        "grpc_target": "localhost:50059",
    }

    grpc_server.stop(0)

def _register_and_login(user_client, name: str, username: str, password: str, role: str = "user"):
    reg = user_client.post(
        "/register",
        json={"name": name, "username": username, "password": password},
    )
    assert reg.status_code == 201
    user_id = reg.json["id"]

    if role != "user":
        with user_client.application.app_context():
            u = user_db.session.get(UserModel, user_id)
            u.role = role
            user_db.session.commit()

    login = user_client.post(
        "/login",
        json={"username": username, "password": password},
    )
    assert login.status_code == 200
    token = login.json["access_token"]
    return user_id, token, {"Authorization": f"Bearer {token}"}

def test_grpc_validate_token_and_interceptor(microservices_env):
    user_client = microservices_env["user_client"]
    target = microservices_env["grpc_target"]

    user_id, token, _ = _register_and_login(user_client, "Artem", "artem_grpc", "secret123")

    with grpc.insecure_channel(target) as channel:
        stub = auth_pb2_grpc.AuthServiceStub(channel)

        resp = stub.ValidateToken(auth_pb2.ValidateTokenRequest(token=token))
        assert resp.is_valid is True
        assert resp.user_id == str(user_id)
        assert "user" in resp.roles

        with pytest.raises(grpc.RpcError) as exc_info:
            stub.ValidateUser(auth_pb2.ValidateUserRequest(user_id=user_id))
        assert exc_info.value.code() == grpc.StatusCode.UNAUTHENTICATED

        valid_user = stub.ValidateUser(
            auth_pb2.ValidateUserRequest(user_id=user_id),
            metadata=[("authorization", f"Bearer {token}")],
        )
        assert valid_user.exists is True
        assert valid_user.role == "user"

def test_rest_create_record_via_grpc(microservices_env):
    user_client = microservices_env["user_client"]
    expense_client = microservices_env["expense_client"]

    user_id, _, headers = _register_and_login(user_client, "Bob", "bob_rest", "secret123")

    cat_resp = expense_client.post(
        "/category",
        headers=headers,
        json={"name": "Food"},
    )
    assert cat_resp.status_code == 201
    category_id = cat_resp.json["id"]

    rec_resp = expense_client.post(
        "/record",
        headers=headers,
        json={"user_id": user_id, "category_id": category_id, "amount": 125.50},
    )
    assert rec_resp.status_code == 201
    assert rec_resp.json["user_id"] == user_id
    assert rec_resp.json["amount"] == 125.5

def test_json_rpc_single_and_batch(microservices_env):
    user_client = microservices_env["user_client"]
    expense_client = microservices_env["expense_client"]

    user_id, _, headers = _register_and_login(user_client, "Alice", "alice_rpc", "secret123")

    cat_resp = expense_client.post(
        "/category",
        headers=headers,
        json={"name": "Transport"},
    )
    assert cat_resp.status_code == 201
    category_id = cat_resp.json["id"]

    single_resp = expense_client.post(
        "/rpc",
        headers=headers,
        json={
            "jsonrpc": "2.0",
            "method": "create_record",
            "params": {"user_id": user_id, "category_id": category_id, "amount": 50.0},
            "id": 10,
        },
    )
    assert single_resp.status_code == 200
    assert single_resp.json["jsonrpc"] == "2.0"
    assert single_resp.json["id"] == 10
    assert single_resp.json["result"]["status"] == "created"

    batch_resp = expense_client.post(
        "/rpc",
        headers=headers,
        json=[
            {
                "jsonrpc": "2.0",
                "method": "create_record",
                "params": {"user_id": user_id, "category_id": category_id, "amount": 100.0},
                "id": 1,
            },
            {
                "jsonrpc": "2.0",
                "method": "create_record",
                "params": {"user_id": user_id, "category_id": category_id, "amount": 45.5},
                "id": 2,
            },
            {
                "jsonrpc": "2.0",
                "method": "unknown_method",
                "params": {},
                "id": 3,
            },
        ],
    )
    assert batch_resp.status_code == 200
    assert isinstance(batch_resp.json, list)
    assert len(batch_resp.json) == 3
    assert batch_resp.json[0]["result"]["status"] == "created"
    assert batch_resp.json[1]["result"]["amount"] == 45.5
    assert batch_resp.json[2]["error"]["code"] == -32601