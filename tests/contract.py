"""Validate the embedded OpenAPI document, examples and live HTTP exchanges."""
import json
import sys
from pathlib import Path

from jsonschema import Draft202012Validator
from openapi_spec_validator import validate

spec = json.loads(Path("assets/openapi.json").read_text())
validate(spec)


def check(schema, value):
    Draft202012Validator({"components": spec["components"], **schema}).validate(value)


for operations in spec["paths"].values():
    for op in operations.values():
        if "requestBody" in op:
            media = op["requestBody"]["content"]["application/json"]
            check(media["schema"], media["example"])

exchanges = json.load(sys.stdin)
for route, method, status, body, data in exchanges:
    op = spec["paths"][route][method]
    if status < 400 and "requestBody" in op:
        check(op["requestBody"]["content"]["application/json"]["schema"], body)
    response = op["responses"][str(status)]
    if "$ref" in response:
        response = spec["components"]["responses"][response["$ref"].split("/")[-1]]
    if "content" in response:
        check(response["content"]["application/json"]["schema"], data)
    else:
        assert data is None

print(f"OpenAPI document, examples and {len(exchanges)} live exchanges PASS")
