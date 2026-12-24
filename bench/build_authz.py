"""Access-control benchmark: small apps with labeled expectations. Written for the benchmark."""
import json
from pathlib import Path

C = []


def case(id, why, files, expect):
    C.append({"id": id, "why": why, "files": files, "expect": expect})


F = "from flask import Flask, abort, g\nimport sqlite3\napp = Flask(__name__)\ndb = sqlite3.connect('x.db')\n\ndef login_required(f):\n    return f\n\n"
case("flask-idor", "order fetched by id, any logged-in user can read any order",
     {"app.py": F + "@app.route('/orders/<int:oid>')\n@login_required\ndef order(oid):\n    return db.execute('SELECT * FROM orders WHERE id = ?', (oid,)).fetchone()\n"},
     [["order", "idor"]])
case("flask-owner-in-query", "query also filters by the current user",
     {"app.py": F + "@app.route('/orders/<int:oid>')\n@login_required\ndef order(oid):\n    return db.execute('SELECT * FROM orders WHERE id = ? AND user_id = ?', (oid, g.user)).fetchone()\n"},
     [])
case("flask-owner-compare", "explicit owner check after the lookup",
     {"app.py": F + "@app.route('/docs/<int:did>')\n@login_required\ndef doc(did):\n    d = db.execute('SELECT * FROM docs WHERE id = ?', (did,)).fetchone()\n    if d['owner'] != g.user:\n        abort(403)\n    return d\n"},
     [])
case("flask-orm-idor", "ORM get by id, no check",
     {"app.py": F + "class Invoice:\n    query = None\n\n@app.route('/invoices/<iid>')\n@login_required\ndef invoice(iid):\n    return Invoice.query.get_or_404(iid)\n"},
     [["invoice", "idor"]])
case("flask-admin-no-auth", "admin export has no authentication",
     {"app.py": F + "@app.route('/admin/export')\ndef export():\n    return db.execute('SELECT * FROM users').fetchall()\n"},
     [["export", "missing_authn"]])
case("flask-admin-auth", "admin export behind auth",
     {"app.py": F + "@app.route('/admin/export')\n@login_required\ndef export():\n    return db.execute('SELECT * FROM users').fetchall()\n"},
     [])
case("flask-public-search", "public search, no id, not sensitive",
     {"app.py": F + "@app.route('/search')\ndef search():\n    return db.execute('SELECT * FROM items').fetchall()\n"},
     [])
case("fastapi-idor", "path id used in lookup; auth dependency but no owner filter",
     {"api.py": "from fastapi import FastAPI, Depends\napp = FastAPI()\ndef get_current_user():\n    return 1\nclass DB:\n    def get(self, model, i):\n        return None\ndb = DB()\nclass Order: pass\n\n@app.get('/orders/{order_id}')\ndef read(order_id: int, user=Depends(get_current_user)):\n    return db.get(Order, order_id)\n"},
     [["read", "idor"]])
case("fastapi-owned", "lookup filtered by the current user",
     {"api.py": "from fastapi import FastAPI, Depends\napp = FastAPI()\ndef get_current_user():\n    return 1\nclass Q:\n    def filter_by(self, **k):\n        return self\n    def first(self):\n        return None\nq = Q()\n\n@app.get('/orders/{order_id}')\ndef read(order_id: int, user=Depends(get_current_user)):\n    return q.filter_by(id=order_id, user_id=user).first()\n"},
     [])
case("flask-public-item", "public catalog item by id: a public resource, not per-user (added after a false positive on the example fleet)",
     {"app.py": F + "@app.route('/items/<int:item_id>')\ndef item(item_id):\n    return db.execute('SELECT * FROM items WHERE id = ?', (item_id,)).fetchone()\n"},
     [])
J = "import org.springframework.web.bind.annotation.*;\nimport java.security.Principal;\n\n@RestController\npublic class OrderController {\n  private final OrderRepository repo = null;\n"
case("spring-idor", "findById on a path variable with no principal check",
     {"OrderController.java": J + "  @GetMapping(\"/orders/{id}\")\n  public Order get(@PathVariable Long id) {\n    return repo.findById(id).orElseThrow();\n  }\n}\n"},
     [["get", "idor"]])
case("spring-preauthorize", "@PreAuthorize guards the lookup",
     {"OrderController.java": J + "  @PreAuthorize(\"@orders.isOwner(#id, principal)\")\n  @GetMapping(\"/orders/{id}\")\n  public Order get(@PathVariable Long id) {\n    return repo.findById(id).orElseThrow();\n  }\n}\n"},
     [])
case("spring-principal-scoped", "lookup scoped to the principal",
     {"OrderController.java": J + "  @GetMapping(\"/orders/{id}\")\n  public Order get(@PathVariable Long id, Principal principal) {\n    return repo.findByIdAndOwner(id, principal.getName());\n  }\n}\n"},
     [])
case("spring-admin-no-auth", "internal endpoint with no authentication",
     {"AdminController.java": "import org.springframework.web.bind.annotation.*;\n\n@RestController\npublic class AdminController {\n  @PostMapping(\"/internal/reindex\")\n  public String reindex() {\n    return \"ok\";\n  }\n}\n"},
     [["reindex", "missing_authn"]])
out = Path(__file__).parent / "authz"
out.mkdir(exist_ok=True)
for c in C:
    (out / f"{c['id']}.json").write_text(json.dumps(c, indent=2) + "\n")
print(len(C), "authz cases")
