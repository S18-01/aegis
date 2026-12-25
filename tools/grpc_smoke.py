"""CI smoke test: start the gRPC server, call every RPC, check answers match REST."""
import json
import sys

sys.path[:0] = ["gen", "."]
import grpc  # noqa: E402
import variantry_pb2 as pb  # noqa: E402
import variantry_pb2_grpc as pbg  # noqa: E402
from variantry.grpc_server import serve  # noqa: E402
from variantry.service import Store  # noqa: E402

store = Store("examples/fleet", "results")
srv = serve(store, 50551)
ch = grpc.insecure_channel("127.0.0.1:50551")
stub = pbg.AssuranceStub(ch)
assert json.loads(stub.ListServices(pb.ListRequest()).json) == store.list()
assert json.loads(stub.GetBuild(pb.ServiceRef(service="checkout-api")).json) == store.build("checkout-api")
assert json.loads(stub.GetAdmission(pb.ServiceRef(service="payments-go")).json)["decision"] == "deny"
a = stub.Ask(pb.Question(question="who owns the open issues in catalog-api?"))
assert a.routed_tool == "findings" and "@team-catalog" in a.answer
try:
    stub.GetBuild(pb.ServiceRef(service="nope"))
    raise SystemExit("expected NOT_FOUND")
except grpc.RpcError as e:
    assert e.code() == grpc.StatusCode.NOT_FOUND
print("gRPC smoke: all RPCs ok")
srv.stop(0)
