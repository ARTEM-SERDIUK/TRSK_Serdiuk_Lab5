from marshmallow import Schema, fields, validate

ALLOWED_ROLES = ("user", "auditor", "admin")

class RegisterSchema(Schema):
    name = fields.Str(
        required=True,
        validate=validate.And(validate.Length(min=1, max=100), validate.Regexp(r".*\S.*")),
    )
    username = fields.Str(
        required=True,
        validate=validate.And(
            validate.Length(min=3, max=80),
            validate.Regexp(r"^[a-zA-Z0-9_.-]+$"),
        ),
    )
    password = fields.Str(
        required=True,
        load_only=True,
        validate=validate.Length(min=6, max=128),
    )

class LoginSchema(Schema):
    username = fields.Str(required=True, validate=validate.Length(min=1, max=80))
    password = fields.Str(required=True, load_only=True, validate=validate.Length(min=1, max=128))

class RoleUpdateSchema(Schema):
    role = fields.Str(required=True, validate=validate.OneOf(ALLOWED_ROLES))

class UserDTOSchema(Schema):
    id = fields.Int(dump_only=True)
    name = fields.Str(dump_only=True)
    username = fields.Str(dump_only=True)
    role = fields.Str(dump_only=True)