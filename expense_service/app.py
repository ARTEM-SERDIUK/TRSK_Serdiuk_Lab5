import os
from datetime import UTC, datetime
from functools import wraps

from flask import Flask, g, jsonify, request
from flask_migrate import Migrate
from grpc_client import UserServiceClient
from marshmallow import ValidationError
from models import CategoryModel, RecordModel, db
from rpc_handler import handle_single_rpc
from schemas import (
    CategoryCreateSchema,
    CategoryDTOSchema,
    CategoryQuerySchema,
    RecordCreateSchema,
    RecordDTOSchema,
    RecordFilterQuerySchema,
)
from sqlalchemy import or_, text

category_create_schema = CategoryCreateSchema()
category_query_schema = CategoryQuerySchema()
category_dto_schema = CategoryDTOSchema()
categories_dto_schema = CategoryDTOSchema(many=True)

record_create_schema = RecordCreateSchema()
record_filter_schema = RecordFilterQuerySchema()
record_dto_schema = RecordDTOSchema()
records_dto_schema = RecordDTOSchema(many=True)

def _extract_bearer_token() -> str:
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        return ""
    return auth_header.removeprefix("Bearer ").strip()

def auth_required(*required_roles: str):
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            token = _extract_bearer_token()
            if not token:
                return jsonify({"error": "unauthorized", "message": "Missing Authorization Header"}), 401

            grpc_client: UserServiceClient = g.grpc_client
            try:
                auth_info = grpc_client.validate_token(token)
            except Exception as exc:
                return jsonify({"error": "service_unavailable", "message": str(exc)}), 503

            if not auth_info.get("is_valid") or auth_info.get("user_id") is None:
                return jsonify({"error": "unauthorized", "message": "Invalid or expired token"}), 401

            user_roles = auth_info.get("roles", [])
            if required_roles and not any(role in user_roles for role in required_roles):
                return jsonify(
                    {
                        "error": "forbidden",
                        "message": "Access denied: insufficient privileges",
                    }
                ), 403

            g.auth_context = {
                "user_id": auth_info["user_id"],
                "roles": user_roles,
                "token": token,
            }
            return fn(*args, **kwargs)

        return wrapper

    return decorator

def create_app(test_config: dict | None = None, grpc_client: UserServiceClient | None = None) -> Flask:
    application = Flask(__name__)
    application.config["SQLALCHEMY_DATABASE_URI"] = os.getenv(
        "DATABASE_URL",
        "postgresql+psycopg2://expense_service:expense_pass@localhost:5432/expense_db",
    )
    application.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
    if test_config:
        application.config.update(test_config)

    db.init_app(application)
    Migrate(application, db)

    client = grpc_client or UserServiceClient()

    @application.before_request
    def attach_grpc_client():
        g.grpc_client = client

    register_routes(application)
    return application

def register_routes(application: Flask) -> None:
    @application.route("/healthz/live", methods=["GET"])
    def liveness_check():
        return jsonify(
            {
                "status": "alive",
                "service": "expense-service",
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
                    "service": "expense-service",
                    "database": "postgresql",
                    "timestamp": datetime.now(UTC).isoformat(),
                }
            ), 200
        except Exception as exc:
            return jsonify(
                {
                    "status": "unavailable",
                    "service": "expense-service",
                    "database": "postgresql",
                    "error": str(exc),
                }
            ), 503

    @application.route("/rpc", methods=["POST"])
    def json_rpc_endpoint():
        payload = request.get_json(silent=True)
        if payload is None:
            return jsonify(
                {
                    "jsonrpc": "2.0",
                    "error": {"code": -32700, "message": "Parse error"},
                    "id": None,
                }
            ), 400

        token = _extract_bearer_token()
        if not token:
            return jsonify(
                {
                    "jsonrpc": "2.0",
                    "error": {"code": -32600, "message": "Unauthorized: missing Bearer token"},
                    "id": None,
                }
            ), 401

        try:
            auth_info = g.grpc_client.validate_token(token)
        except Exception as exc:
            return jsonify(
                {
                    "jsonrpc": "2.0",
                    "error": {"code": -32603, "message": f"Auth service unavailable: {exc}"},
                    "id": None,
                }
            ), 503

        if not auth_info.get("is_valid") or auth_info.get("user_id") is None:
            return jsonify(
                {
                    "jsonrpc": "2.0",
                    "error": {"code": -32600, "message": "Unauthorized: invalid token"},
                    "id": None,
                }
            ), 401

        auth_context = {
            "user_id": auth_info["user_id"],
            "roles": auth_info.get("roles", []),
        }

        if isinstance(payload, list):
            if not payload:
                return jsonify(
                    {
                        "jsonrpc": "2.0",
                        "error": {"code": -32600, "message": "Invalid Request: empty batch"},
                        "id": None,
                    }
                ), 400
            results = [
                handle_single_rpc(item, auth_context, g.grpc_client, token)
                for item in payload
            ]
            return jsonify(results), 200

        if isinstance(payload, dict):
            result = handle_single_rpc(payload, auth_context, g.grpc_client, token)
            return jsonify(result), 200

        return jsonify(
            {
                "jsonrpc": "2.0",
                "error": {"code": -32600, "message": "Invalid Request"},
                "id": None,
            }
        ), 400

    @application.route("/category", methods=["GET"])
    @auth_required()
    def get_categories():
        try:
            query_params = category_query_schema.load(request.args)
        except ValidationError as err:
            return jsonify({"error": "invalid_request", "errors": err.messages}), 400

        roles = g.auth_context["roles"]
        current_id = g.auth_context["user_id"]
        token = g.auth_context["token"]
        requested_user_id = query_params.get("user_id")

        if "admin" in roles or "auditor" in roles:
            if requested_user_id is None:
                categories = (
                    CategoryModel.query.filter(CategoryModel.user_id.is_(None))
                    .order_by(CategoryModel.id)
                    .all()
                )
            else:
                try:
                    user_check = g.grpc_client.validate_user(requested_user_id, token)
                except PermissionError as exc:
                    return jsonify({"error": "forbidden", "message": str(exc)}), 403
                if not user_check["exists"]:
                    return jsonify(
                        {
                            "error": "not_found",
                            "message": f"User {requested_user_id} not found",
                        }
                    ), 404
                categories = (
                    CategoryModel.query.filter(
                        or_(
                            CategoryModel.user_id.is_(None),
                            CategoryModel.user_id == requested_user_id,
                        )
                    )
                    .order_by(CategoryModel.id)
                    .all()
                )
        else:
            if requested_user_id is not None and requested_user_id != current_id:
                return jsonify(
                    {
                        "error": "not_found",
                        "message": f"User {requested_user_id} not found",
                    }
                ), 404
            categories = (
                CategoryModel.query.filter(
                    or_(
                        CategoryModel.user_id.is_(None),
                        CategoryModel.user_id == current_id,
                    )
                )
                .order_by(CategoryModel.id)
                .all()
            )

        return jsonify(categories_dto_schema.dump(categories)), 200

    @application.route("/category", methods=["POST"])
    @auth_required("user", "admin")
    def create_personal_category():
        payload = request.get_json(silent=True) or {}
        try:
            data = category_create_schema.load(payload)
        except ValidationError as err:
            return jsonify({"error": "invalid_request", "errors": err.messages}), 400

        roles = g.auth_context["roles"]
        current_id = g.auth_context["user_id"]
        token = g.auth_context["token"]
        target_user_id = data.get("user_id")

        if "admin" in roles:
            if target_user_id is not None:
                try:
                    user_check = g.grpc_client.validate_user(target_user_id, token)
                except PermissionError as exc:
                    return jsonify({"error": "forbidden", "message": str(exc)}), 403
                if not user_check["exists"]:
                    return jsonify(
                        {
                            "error": "not_found",
                            "message": f"User {target_user_id} does not exist",
                        }
                    ), 404
        else:
            if target_user_id is not None and target_user_id != current_id:
                return jsonify(
                    {
                        "error": "forbidden",
                        "message": "Access denied: insufficient privileges",
                    }
                ), 403
            target_user_id = current_id

        category = CategoryModel(name=data["name"].strip(), user_id=target_user_id)
        db.session.add(category)
        db.session.commit()
        return jsonify(category_dto_schema.dump(category)), 201

    @application.route("/category/global", methods=["POST"])
    @auth_required("admin")
    def create_global_category():
        payload = request.get_json(silent=True) or {}
        try:
            data = category_create_schema.load(payload)
        except ValidationError as err:
            return jsonify({"error": "invalid_request", "errors": err.messages}), 400

        category = CategoryModel(name=data["name"].strip(), user_id=None)
        db.session.add(category)
        db.session.commit()
        return jsonify(category_dto_schema.dump(category)), 201

    @application.route("/category/<int:category_id>", methods=["DELETE"])
    @auth_required("user", "admin")
    def delete_category(category_id: int):
        category = db.session.get(CategoryModel, category_id)
        if not category:
            return jsonify(
                {"error": "not_found", "message": f"Category {category_id} not found"}
            ), 404

        roles = g.auth_context["roles"]
        if "admin" not in roles:
            if category.user_id is None:
                return jsonify(
                    {
                        "error": "forbidden",
                        "message": "Access denied: insufficient privileges",
                    }
                ), 403
            if category.user_id != g.auth_context["user_id"]:
                return jsonify(
                    {
                        "error": "not_found",
                        "message": f"Category {category_id} not found",
                    }
                ), 404

        db.session.delete(category)
        db.session.commit()
        return "", 204

    @application.route("/record", methods=["POST"])
    @auth_required("user", "admin")
    def create_record():
        payload = request.get_json(silent=True) or {}
        try:
            data = record_create_schema.load(payload)
        except ValidationError as err:
            return jsonify({"error": "invalid_request", "errors": err.messages}), 400

        roles = g.auth_context["roles"]
        current_id = g.auth_context["user_id"]
        token = g.auth_context["token"]
        target_user_id = data.get("user_id", current_id)

        if "admin" not in roles and target_user_id != current_id:
            return jsonify(
                {
                    "error": "forbidden",
                    "message": "Access denied: insufficient privileges",
                }
            ), 403

        try:
            user_check = g.grpc_client.validate_user(target_user_id, token)
        except PermissionError as exc:
            return jsonify({"error": "forbidden", "message": str(exc)}), 403
        except RuntimeError as exc:
            return jsonify({"error": "service_unavailable", "message": str(exc)}), 503

        if not user_check["exists"]:
            return jsonify(
                {"error": "not_found", "message": f"User {target_user_id} does not exist"}
            ), 404

        category = db.session.get(CategoryModel, data["category_id"])
        if not category:
            return jsonify(
                {
                    "error": "not_found",
                    "message": f"Category {data['category_id']} does not exist",
                }
            ), 404

        if category.user_id is not None and category.user_id != target_user_id:
            return jsonify(
                {
                    "error": "forbidden_category",
                    "message": "Personal category belongs to another user",
                }
            ), 403

        record = RecordModel(
            user_id=target_user_id,
            category_id=category.id,
            amount=data["amount"],
        )
        db.session.add(record)
        db.session.commit()
        return jsonify(record_dto_schema.dump(record)), 201

    @application.route("/record/<int:record_id>", methods=["GET"])
    @auth_required()
    def get_record(record_id: int):
        record = db.session.get(RecordModel, record_id)
        if not record:
            return jsonify(
                {"error": "not_found", "message": f"Record {record_id} not found"}
            ), 404

        roles = g.auth_context["roles"]
        if "admin" not in roles and "auditor" not in roles and record.user_id != g.auth_context["user_id"]:
            return jsonify(
                {"error": "not_found", "message": f"Record {record_id} not found"}
            ), 404

        return jsonify(record_dto_schema.dump(record)), 200

    @application.route("/record/<int:record_id>", methods=["DELETE"])
    @auth_required("user", "admin")
    def delete_record(record_id: int):
        record = db.session.get(RecordModel, record_id)
        if not record:
            return jsonify(
                {"error": "not_found", "message": f"Record {record_id} not found"}
            ), 404

        roles = g.auth_context["roles"]
        if "admin" not in roles and record.user_id != g.auth_context["user_id"]:
            return jsonify(
                {"error": "not_found", "message": f"Record {record_id} not found"}
            ), 404

        db.session.delete(record)
        db.session.commit()
        return "", 204

    @application.route("/record", methods=["GET"])
    @auth_required()
    def filter_records():
        if "user_id" not in request.args and "category_id" not in request.args:
            return jsonify(
                {
                    "error": "invalid_request",
                    "message": (
                        "At least one query parameter ('user_id' or 'category_id') "
                        "is required for filtration"
                    ),
                }
            ), 400

        try:
            query_params = record_filter_schema.load(request.args)
        except ValidationError as err:
            return jsonify({"error": "invalid_request", "errors": err.messages}), 400

        roles = g.auth_context["roles"]
        current_id = g.auth_context["user_id"]
        query = RecordModel.query

        if "admin" in roles or "auditor" in roles:
            if "user_id" in query_params:
                query = query.filter_by(user_id=query_params["user_id"])
        else:
            if "user_id" in query_params and query_params["user_id"] != current_id:
                return jsonify(
                    {
                        "error": "forbidden",
                        "message": "Access denied: insufficient privileges",
                    }
                ), 403
            query = query.filter_by(user_id=current_id)

        if "category_id" in query_params:
            query = query.filter_by(category_id=query_params["category_id"])

        records = query.order_by(RecordModel.id).all()
        return jsonify(records_dto_schema.dump(records)), 200

app = create_app()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080)