"""gRPC front for the assurance service (proto/variantry.proto).

    python -m grpc_tools.protoc -Iproto --python_out=gen --grpc_python_out=gen proto/variantry.proto
    PYTHONPATH=gen:. python -m variantry.grpc_server --port 50051

Needs grpcio (CI installs it); the REST server needs nothing beyond the standard library.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
from concurrent import futures

import grpc  # noqa: requires grpcio
import variantry_pb2 as pb  # generated
import variantry_pb2_grpc as pbg  # generated

from .service import Store


def _doc(obj, ctx):
    if obj is None:
        ctx.abort(grpc.StatusCode.NOT_FOUND, "not found")
    return pb.Document(json=json.dumps(obj), generated_at=dt.datetime.now(dt.timezone.utc).isoformat())


class Assurance(pbg.AssuranceServicer):
    def __init__(self, store: Store, client=None):
        self.s, self.client = store, client

    def _svc(self, name, ctx):
        if name not in self.s.services:
            ctx.abort(grpc.StatusCode.NOT_FOUND, f"unknown service {name!r}")
        return name

    def ListServices(self, req, ctx):
        return _doc(self.s.list(), ctx)

    def GetService(self, req, ctx):
        return _doc(self.s.summary(self._svc(req.service, ctx)), ctx)

    def GetBuild(self, req, ctx):
        return _doc(self.s.build(self._svc(req.service, ctx)), ctx)

    def GetDependency(self, req, ctx):
        return _doc(self.s.dependency(self._svc(req.service, ctx), req.package), ctx)

    def GetFindings(self, req, ctx):
        return _doc(self.s.findings(self._svc(req.service, ctx)), ctx)

    def GetAdmission(self, req, ctx):
        return _doc(self.s._adm(self._svc(req.service, ctx)), ctx)

    def GetOwner(self, req, ctx):
        return _doc(self.s.owner(req.owner), ctx)

    def GetExposure(self, req, ctx):
        if not req.package:
            ctx.abort(grpc.StatusCode.INVALID_ARGUMENT, "package required")
        return _doc(self.s.exposure(req.package, req.below or None, req.ecosystem or "PyPI"), ctx)

    def Ask(self, req, ctx):
        if not req.question.strip() or len(req.question) > 500:
            ctx.abort(grpc.StatusCode.INVALID_ARGUMENT, "question required, at most 500 characters")
        r = self.s.answer(req.question, self.client)
        return pb.Answer(answer=r["answer"], routed_tool=r["routed_to"]["tool"], evidence_json=json.dumps(r["evidence"]))


def serve(store, port, client=None):
    srv = grpc.server(futures.ThreadPoolExecutor(max_workers=8))
    pbg.add_AssuranceServicer_to_server(Assurance(store, client), srv)
    srv.add_insecure_port(f"127.0.0.1:{port}")
    srv.start()
    return srv


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--fleet", default="examples/fleet")
    ap.add_argument("--results", default="results")
    ap.add_argument("--pub")
    ap.add_argument("--port", type=int, default=50051)
    a = ap.parse_args(argv)
    srv = serve(Store(a.fleet, a.results, a.pub), a.port)
    print(f"variantry gRPC on 127.0.0.1:{a.port}")
    srv.wait_for_termination()


if __name__ == "__main__":
    main()
