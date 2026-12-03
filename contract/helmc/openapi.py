"""Validation of replies against agent-rs/openapi.json (OpenAPI 3.1, JSON Schema 2020-12)."""
import json
import os
import re

import jsonschema

HERE = os.path.dirname(os.path.abspath(__file__))
SPEC_PATH = os.environ.get("HELM_OPENAPI") or os.path.join(HERE, "..", "..", "agent-rs", "openapi.json")

with open(SPEC_PATH) as _f:
    SPEC = json.load(_f)

# Prefix routes (CONTRACT.md section 6): the parameter takes the whole remainder of the path.
GREEDY = {"path", "procedure"}


def _regex(template):
    out = ""
    for part in re.split(r"(\{[^}]+\})", template):
        if part.startswith("{"):
            out += "(.+)" if part[1:-1] in GREEDY else "([^/]+)"
        else:
            out += re.escape(part)
    return re.compile(out + "$")


OPERATIONS = []  # (method, template, regex, operation)
for _template, _ops in SPEC["paths"].items():
    for _method, _op in _ops.items():
        if _method in ("get", "post", "put"):
            OPERATIONS.append((_method.upper(), _template, _regex(_template), _op))
# Literal templates before parameterised ones (`/events/history` is not `/events`, `/shield/panic` not `/shield/ip/x`).
OPERATIONS.sort(key=lambda o: ("{" in o[1], -len(o[1])))


def operation(method, path):
    path = path.split("?", 1)[0]
    for m, template, rx, op in OPERATIONS:
        if m == method and rx.fullmatch(path):
            return template, op
    return None, None


def by_id(operation_id):
    for m, template, _, op in OPERATIONS:
        if op.get("operationId") == operation_id:
            return m, template, op
    raise KeyError(operation_id)


def _schema(ref_or_schema):
    # A standalone schema with the components available for $ref.
    return {"$schema": "https://json-schema.org/draft/2020-12/schema", "components": SPEC["components"], **ref_or_schema}


def response_schema(op, status):
    responses = op.get("responses") or {}
    # `default` documents every other status (the Dokploy/Coolify proxy passes the panel's own answers through).
    resp = responses.get(str(status), responses.get("default"))
    if resp is None:
        return None, False
    content = resp.get("content") or {}
    media = content.get("application/json") or next(iter(content.values()), None)
    if media is None or "schema" not in media:
        return None, True
    return media["schema"], True


def _short(message):
    return message if len(message) <= 300 else message[:150] + " ... " + message[-140:]


def validate(method, path, status, body):
    """Returns a list of problems (empty when the reply matches the document)."""
    template, op = operation(method, path)
    if op is None:
        return []
    schema, documented = response_schema(op, status)
    if not documented:
        return [f"{method} {template}: status {status} is not documented (documented: {sorted(op.get('responses', {}))})"]
    if schema is None or not isinstance(body, (dict, list)):
        return []
    validator = jsonschema.Draft202012Validator(_schema(schema))
    return [f"{method} {template} {status}: {'/'.join(map(str, e.absolute_path)) or '<root>'}: {_short(e.message)}"
            for e in sorted(validator.iter_errors(body), key=lambda e: list(map(str, e.absolute_path)))][:20]
