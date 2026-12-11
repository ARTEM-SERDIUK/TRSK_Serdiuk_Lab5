from marshmallow import ValidationError
from models import CategoryModel, RecordModel, db
from schemas import (
    CategoryCreateSchema,
    CategoryDTOSchema,
    RecordCreateSchema,
    RecordDTOSchema,
)

record_create_schema = RecordCreateSchema()
record_dto_schema = RecordDTOSchema()
records_dto_schema = RecordDTOSchema(many=True)
category_create_schema = CategoryCreateSchema()
category_dto_schema = CategoryDTOSchema()
categories_dto_schema = CategoryDTOSchema(many=True)

def _rpc_result(result, req_id):
    return {"jsonrpc": "2.0", "result": result, "id": req_id}

def _rpc_error(code: int, message: str, req_id=None, data=None):
    error_obj = {"code": code, "message": message}
    if data is not None:
        error_obj["data"] = data
    return {"jsonrpc": "2.0", "error": error_obj, "id": req_id}

def handle_single_rpc(item, auth_context: dict, grpc_client, raw_token: str) -> dict | None:
    if not isinstance(item, dict) or item.get("jsonrpc") != "2.0":
        return _rpc_error(-32600, "Invalid Request", item.get("id") if isinstance(item, dict) else None)

    req_id = item.get("id")
    method = item.get("method")
    params = item.get("params") or {}

    if not isinstance(method, str) or not isinstance(params, dict):
        return _rpc_error(-32600, "Invalid Request", req_id)

    current_id = auth_context["user_id"]
    roles = auth_context["roles"]

    try:
        if method == "create_record":
            if not any(r in roles for r in ("user", "admin")):
                return _rpc_error(-32600, "Forbidden: insufficient privileges", req_id)

            try:
                data = record_create_schema.load(params)
            except ValidationError as err:
                return _rpc_error(-32602, "Invalid params", req_id, err.messages)

            target_user_id = data.get("user_id", current_id)
            if "admin" not in roles and target_user_id != current_id:
                return _rpc_error(-32600, "Forbidden: cannot create record for another user", req_id)

            user_check = grpc_client.validate_user(target_user_id, raw_token)
            if not user_check["exists"]:
                return _rpc_error(-32602, f"User {target_user_id} does not exist", req_id)

            category = db.session.get(CategoryModel, data["category_id"])
            if not category:
                return _rpc_error(-32602, f"Category {data['category_id']} does not exist", req_id)

            if category.user_id is not None and category.user_id != target_user_id:
                return _rpc_error(-32600, "Forbidden: personal category belongs to another user", req_id)

            record = RecordModel(
                user_id=target_user_id,
                category_id=category.id,
                amount=data["amount"],
            )
            db.session.add(record)
            db.session.commit()
            dumped = record_dto_schema.dump(record)
            dumped["record_id"] = record.id
            dumped["status"] = "created"
            return _rpc_result(dumped, req_id)

        if method == "get_records":
            query = RecordModel.query
            if "admin" in roles or "auditor" in roles:
                if "user_id" in params:
                    query = query.filter_by(user_id=params["user_id"])
            else:
                if "user_id" in params and params["user_id"] != current_id:
                    return _rpc_error(-32600, "Forbidden: insufficient privileges", req_id)
                query = query.filter_by(user_id=current_id)

            if "category_id" in params:
                query = query.filter_by(category_id=params["category_id"])

            records = query.order_by(RecordModel.id).all()
            return _rpc_result(records_dto_schema.dump(records), req_id)

        if method == "create_category":
            if not any(r in roles for r in ("user", "admin")):
                return _rpc_error(-32600, "Forbidden: insufficient privileges", req_id)

            try:
                data = category_create_schema.load(params)
            except ValidationError as err:
                return _rpc_error(-32602, "Invalid params", req_id, err.messages)

            target_user_id = data.get("user_id")
            if "admin" in roles:
                if target_user_id is not None:
                    user_check = grpc_client.validate_user(target_user_id, raw_token)
                    if not user_check["exists"]:
                        return _rpc_error(-32602, f"User {target_user_id} does not exist", req_id)
            else:
                if target_user_id is not None and target_user_id != current_id:
                    return _rpc_error(-32600, "Forbidden: insufficient privileges", req_id)
                target_user_id = current_id

            category = CategoryModel(name=data["name"].strip(), user_id=target_user_id)
            db.session.add(category)
            db.session.commit()
            return _rpc_result(category_dto_schema.dump(category), req_id)

        if method == "get_categories":
            categories = CategoryModel.query.filter(
                (CategoryModel.user_id.is_(None)) | (CategoryModel.user_id == current_id)
            ).order_by(CategoryModel.id).all()
            return _rpc_result(categories_dto_schema.dump(categories), req_id)

        return _rpc_error(-32601, f"Method '{method}' not found", req_id)

    except PermissionError as exc:
        db.session.rollback()
        return _rpc_error(-32600, str(exc), req_id)
    except Exception as exc:
        db.session.rollback()
        return _rpc_error(-32603, f"Internal error: {exc}", req_id)