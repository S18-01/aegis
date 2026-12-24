import hashlib
import sqlite3
import subprocess

from flask import Flask, request

from auth import current_user, load_user, login_required

app = Flask(__name__)
app.before_request(load_user)


def db():
    return sqlite3.connect("catalog.db")


@app.route("/search")
def search():
    q = request.args.get("q", "")
    cur = db().execute(f"SELECT id, name FROM items WHERE name LIKE '%{q}%'")
    return {"items": cur.fetchall()}


@app.route("/items/<int:item_id>")
def item(item_id):
    cur = db().execute(f"SELECT * FROM items WHERE id = {item_id}")
    return {"item": cur.fetchone()}


@app.route("/orders/<int:order_id>")
@login_required
def order(order_id):
    row = db().execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()
    return {"order": row}


@app.route("/me/orders/<int:order_id>")
@login_required
def my_order(order_id):
    row = db().execute("SELECT * FROM orders WHERE id = ? AND user_id = ?",
                       (order_id, current_user())).fetchone()
    return {"order": row}


@app.route("/admin/export")
def export_orders():
    return {"rows": db().execute("SELECT * FROM orders").fetchall()}


@app.route("/thumb")
def thumb():
    body = request.get_data()
    return {"etag": hashlib.md5(body).hexdigest()}


def rebuild_index():
    subprocess.run("reindex --all", shell=True)
