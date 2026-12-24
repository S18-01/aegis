from flask import Flask, request

from checkout import config

app = Flask(__name__)


@app.route("/cart/import", methods=["POST"])
def import_cart():
    cart = config.parse_cart(request.data)
    return {"items": len(cart)}
