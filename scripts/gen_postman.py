#!/usr/bin/env python3
"""Generate a Postman v2.1 collection + environment from docs/swagger/swagger.json.

Usage: python3 scripts/gen_postman.py

* One folder per Swagger tag, requests named by their summary.
* Example request bodies are built from the schema examples.
* "Login" / "Complete login with a 2FA code" / "Refresh" requests store the
  returned tokens in collection variables, so every other request works
  immediately (collection-level Bearer auth uses {{accessToken}}).
"""
import json
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parent.parent
spec = json.loads((ROOT / "docs/swagger/swagger.json").read_text())
defs = spec.get("definitions", {})

SAVE_TOKENS = """
const body = pm.response.json();
const d = body && body.data;
if (d && d.access_token) {
  pm.collectionVariables.set('accessToken', d.access_token);
  pm.collectionVariables.set('refreshToken', d.refresh_token);
  console.log('Saved tokens for', d.user && d.user.email, d.tenant ? '@ ' + d.tenant.code : '(platform)');
}
if (d && d.mfa_token) { pm.collectionVariables.set('mfaToken', d.mfa_token); }
""".strip().splitlines()

OVERRIDES = {  # nicer default bodies for the most used requests
    ("post", "/auth/login"): {"email": "owner@neosofttech.test", "password": "Passw0rd!", "tenant_code": "neosofttech"},
    ("post", "/auth/refresh"): {"refresh_token": "{{refreshToken}}"},
    ("post", "/auth/login/mfa"): {"mfa_token": "{{mfaToken}}", "code": "123456"},
    ("post", "/auth/switch-tenant"): {"tenant_code": "airtel"},
}


def example(schema, depth=0):
    if depth > 6 or schema is None:
        return None
    if "$ref" in schema:
        return example(defs.get(schema["$ref"].split("/")[-1]), depth + 1)
    if "allOf" in schema:
        out = {}
        for s in schema["allOf"]:
            v = example(s, depth + 1)
            if isinstance(v, dict):
                out.update(v)
        return out
    if "example" in schema:
        ex = schema["example"]
        if schema.get("type") == "array" and isinstance(ex, str):
            return [x for x in ex.split(",") if x]
        return ex
    t = schema.get("type")
    if t == "object" or "properties" in schema:
        return {k: example(v, depth + 1) for k, v in schema.get("properties", {}).items()}
    if t == "array":
        item = example(schema.get("items", {}), depth + 1)
        return [] if item is None else [item]
    return {"string": "", "integer": 0, "number": 0, "boolean": False}.get(t)


folders = {}
for path, methods in spec["paths"].items():
    for method, op in methods.items():
        tag = (op.get("tags") or ["Other"])[0]
        pm_path = re.sub(r"\{(\w+)\}", r":\1", path)
        segments = [s for s in pm_path.strip("/").split("/")]
        headers, query, variables, body = [], [], [], None
        for p in op.get("parameters", []):
            where = p.get("in")
            if where == "path":
                variables.append({"key": p["name"], "value": "", "description": p.get("description", "")})
            elif where == "query":
                query.append({"key": p["name"], "value": "", "description": p.get("description", ""), "disabled": True})
            elif where == "header":
                headers.append({"key": p["name"], "value": "", "description": p.get("description", ""), "disabled": True})
            elif where == "body":
                body = {"mode": "raw", "raw": json.dumps(OVERRIDES.get((method, path), example(p.get("schema"))), indent=2),
                        "options": {"raw": {"language": "json"}}}
            elif where == "formData":
                body = {"mode": "formdata", "formdata": [{"key": p["name"], "type": "file", "src": ""}]}
        item = {
            "name": op.get("summary", f"{method.upper()} {path}"),
            "request": {
                "method": method.upper(),
                "header": headers,
                "url": {"raw": "{{baseUrl}}/api/v1" + pm_path, "host": ["{{baseUrl}}"],
                        "path": ["api", "v1"] + segments, "query": query, "variable": variables},
                "description": op.get("description", ""),
            },
        }
        if body:
            item["request"]["body"] = body
        if not op.get("security"):
            item["request"]["auth"] = {"type": "noauth"}
        elif any("ApiKeyAuth" in s for s in op["security"]) and not any("BearerAuth" in s for s in op["security"]):
            item["request"]["auth"] = {"type": "apikey", "apikey": [{"key": "key", "value": "X-API-Key"}, {"key": "value", "value": "{{apiKey}}"}]}
        if path in ("/auth/login", "/auth/login/mfa", "/auth/refresh", "/auth/switch-tenant"):
            item["event"] = [{"listen": "test", "script": {"type": "text/javascript", "exec": SAVE_TOKENS}}]
        folders.setdefault(tag, []).append(item)

order = ["Auth", "Me", "Organization", "Users", "Roles", "Role assignments", "Permissions", "Invitations",
         "API keys", "Audit logs", "Platform"]
collection = {
    "info": {
        "name": spec["info"]["title"],
        "description": "Generated from docs/swagger/swagger.json. Run 'Auth > Log in' first: tokens are stored automatically.\n\n"
                       "Demo accounts (password Passw0rd!): owner@neosofttech.test, admin@neosofttech.test, manager@neosofttech.test (tenant neosofttech), "
                       "owner@airtel.test (airtel), ravi@example.test (both). Platform admin: admin@platform.local / Admin@12345 (no tenant_code).",
        "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json",
    },
    "auth": {"type": "bearer", "bearer": [{"key": "token", "value": "{{accessToken}}", "type": "string"}]},
    "variable": [
        {"key": "baseUrl", "value": "http://localhost:8080"},
        {"key": "accessToken", "value": ""},
        {"key": "refreshToken", "value": ""},
        {"key": "mfaToken", "value": ""},
        {"key": "apiKey", "value": ""},
    ],
    "item": [{"name": t, "item": folders[t]} for t in sorted(folders, key=lambda t: order.index(t) if t in order else 99)],
}
out = ROOT / "docs/postman"
out.mkdir(parents=True, exist_ok=True)
(out / "collection.json").write_text(json.dumps(collection, indent=2) + "\n")
env = {"name": "Local (docker compose)", "values": [{"key": "baseUrl", "value": "http://localhost:8080", "enabled": True}]}
(out / "environment.local.json").write_text(json.dumps(env, indent=2) + "\n")
print(f"wrote {sum(len(v) for v in folders.values())} requests in {len(folders)} folders")
