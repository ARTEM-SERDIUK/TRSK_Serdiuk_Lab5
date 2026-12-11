from marshmallow import Schema, fields, validate


class CategoryCreateSchema(Schema):
    name = fields.Str(
        required=True,
        validate=validate.And(validate.Length(min=1, max=100), validate.Regexp(r".*\S.*")),
    )
    user_id = fields.Int(required=False, allow_none=True, load_default=None)

class CategoryQuerySchema(Schema):
    user_id = fields.Int(required=False, allow_none=True, load_default=None)

class RecordCreateSchema(Schema):
    user_id = fields.Int(required=False, validate=validate.Range(min=1))
    category_id = fields.Int(required=True, validate=validate.Range(min=1))
    amount = fields.Decimal(
        required=True,
        as_string=False,
        places=2,
        validate=validate.Range(min=0.01),
    )

class RecordFilterQuerySchema(Schema):
    user_id = fields.Int(required=False, validate=validate.Range(min=1))
    category_id = fields.Int(required=False, validate=validate.Range(min=1))

class CategoryDTOSchema(Schema):
    id = fields.Int(dump_only=True)
    name = fields.Str(dump_only=True)
    user_id = fields.Int(dump_only=True, allow_none=True)
    is_global = fields.Method("get_is_global", dump_only=True)

    def get_is_global(self, obj):
        return obj.user_id is None

class RecordDTOSchema(Schema):
    id = fields.Int(dump_only=True)
    user_id = fields.Int(dump_only=True)
    category_id = fields.Int(dump_only=True)
    created_at = fields.DateTime(format="iso", dump_only=True)
    amount = fields.Float(dump_only=True)