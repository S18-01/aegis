import functools

from flask import abort, g, request


def current_user():
    return g.user


def login_required(view):
    @functools.wraps(view)
    def wrapped(*a, **kw):
        if not getattr(g, "user", None):
            abort(401)
        return view(*a, **kw)
    return wrapped


def load_user():
    g.user = request.headers.get("X-User")
