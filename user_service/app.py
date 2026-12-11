import os
from datetime import UTC, datetime

from auth import (
    hash_password,
    jwt,
    register_jwt_callbacks,
    roles_required,
    verify_password,
)
from flask import Flask, jsonify, request
from flask_jwt_extended import (
    create_access_token,
    get_jwt,
    get_jwt_identity,
    jwt_required,
)
from flask_migrate import Migrate
from grpc_server import start_grpc_in_background
from marshmallow import ValidationError
from models import UserModel, db
from schemas import (
    LoginSchema,
    RegisterSchema,
    RoleUpdateSchema,
    UserDTOSchema,
)
from sqlalchemy import text

register_schema = RegisterSchema()
login_schema = LoginSchema()
role_update_schema = RoleUpdateSchema()
user_dto_schema = UserDTOSchema()
users_dto_schema = UserDTOSchema(many=True)

def _current_user_id() -> int:
    return int(get_jwt_identity())

def _current_roles() -> list[str]:
    return get_jwt().get("roles", [])

def create_app(test_config: dict | None = None, start_grpc: bool = True) -> Flask:
    application = Flask(__name__)
    application.config["SQLALCHEMY_DATABASE_URI"] = os.getenv(
        "DATABASE_URL",
        "postgresql+psycopg2://user_service:user_pass@localhost:5433/user_db",
    )
    application.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
    application.config["JWT_SECRET_KEY"] = os.getenv(
        "JWT_SECRET_KEY",
        "dev-super-secret-jwt-key-change-me",
    )
    if test_config:
        application.config.update(test_config)

    db.init_app(application)
    Migrate(application, db)
    jwt.init_app(application)
    register_jwt_callbacks(jwt)

    register_routes(application)

    if start_grpc and not application.config.get("TESTING"):
        start_grpc_in_background(application)

    return application

def register_routes(application: Flask) -> None:
    @application.route("/healthz/live", methods=["GET"])
    def liveness_check():
        return jsonify(
            {
                "status": "alive",
                "service": "user-service",
                "timestamp": datetime.now(UTC).isoformat(),
            }
        ), 200

    @application.route("/healthz/ready", methods=["GET"])
    def readiness_check():
        try:
            db.session.execute(text("SELECT 1"))
            return jsonify(
                {
                    "status": "ready",
                    "service": "user-service",
                    "database": "postgresql",
                    "timestamp": datetime.now(UTC).isoformat(),
                }
            ), 200
        except Exception as exc:
            return jsonify(
                {
                    "status": "unavailable",
                    "service": "user-service",
                    "database": "postgresql",
                    "error": str(exc),
                }
            ), 503

    @application.route("/register", methods=["POST"])
    def register():
        payload = request.get_json(silent=True) or {}
        try:
            data = register_schema.load(payload)
        except ValidationError as err:
            return jsonify({"error": "invalid_request", "errors": err.messages}), 400

        username = data["username"].strip()
        if UserModel.query.filter_by(username=username).first():
            return jsonify(
                {"error": "conflict", "message": "Username already exists"}
            ), 409

        user = UserModel(
            name=data["name"].strip(),
            username=username,
            password_hash=hash_password(data["password"]),
            role="user",
        )
        db.session.add(user)
        db.session.commit()
        return jsonify(user_dto_schema.dump(user)), 201

    @application.route("/login", methods=["POST"])
    def login():
        payload = request.get_json(silent=True) or {}
        try:
            data = login_schema.load(payload)
        except ValidationError as err:
            return jsonify({"error": "invalid_request", "errors": err.messages}), 400

        user = UserModel.query.filter_by(username=data["username"].strip()).first()
        if not user or not verify_password(data["password"], user.password_hash):
            return jsonify(
                {"error": "unauthorized", "message": "Invalid username or password"}
            ), 401

        access_token = create_access_token(
            identity=str(user.id),
            additional_claims={"roles": [user.role]},
        )
        return jsonify(
            {
                "access_token": access_token,
                "token_type": "Bearer",
                "user": user_dto_schema.dump(user),
            }
        ), 200

    @application.route("/users", methods=["GET"])
    @roles_required("auditor", "admin")
    def get_users():
        users = UserModel.query.order_by(UserModel.id).all()
        return jsonify(users_dto_schema.dump(users)), 200

    @application.route("/user/<int:user_id>", methods=["GET"])
    @jwt_required()
    def get_user(user_id: int):
        roles = _current_roles()
        if "admin" not in roles and "auditor" not in roles and user_id != _current_user_id():
            return jsonify({"error": "not_found", "message": f"User {user_id} not found"}), 404

        user = db.session.get(UserModel, user_id)
        if not user:
            return jsonify({"error": "not_found", "message": f"User {user_id} not found"}), 404
        return jsonify(user_dto_schema.dump(user)), 200

    @application.route("/user/<int:user_id>", methods=["DELETE"])
    @roles_required("admin")
    def delete_user(user_id: int):
        user = db.session.get(UserModel, user_id)
        if not user:
            return jsonify({"error": "not_found", "message": f"User {user_id} not found"}), 404
        db.session.delete(user)
        db.session.commit()
        return "", 204

    @application.route("/user/<int:user_id>/role", methods=["PATCH"])
    @roles_required("admin")
    def update_user_role(user_id: int):
        payload = request.get_json(silent=True) or {}
        try:
            data = role_update_schema.load(payload)
        except ValidationError as err:
            return jsonify({"error": "invalid_request", "errors": err.messages}), 400

        user = db.session.get(UserModel, user_id)
        if not user:
            return jsonify({"error": "not_found", "message": f"User {user_id} not found"}), 404

        user.role = data["role"]
        db.session.commit()
        return jsonify(user_dto_schema.dump(user)), 200

app = create_app(start_grpc=os.getenv("START_GRPC_ON_INIT", "true").lower() == "true")

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080)