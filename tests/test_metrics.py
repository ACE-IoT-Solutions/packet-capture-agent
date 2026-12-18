import gzip
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from queue import Queue
from threading import Thread

import pytest
from opentelemetry.proto.collector.metrics.v1.metrics_service_pb2 import (
    ExportMetricsServiceRequest,
)
from packet_capture.metrics import OtlpMetrics


@pytest.fixture
def receiver():
    requests = Queue()

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            if self.headers.get("Content-Encoding") == "gzip":
                body = gzip.decompress(body)
            request = ExportMetricsServiceRequest.FromString(body)
            requests.put((self.path, request))
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}", requests
    server.shutdown()
    server.server_close()
    thread.join()


def collect(publisher, requests):
    assert publisher.provider.force_flush()
    path, request = requests.get(timeout=5)
    assert path == "/v1/metrics"
    resource = request.resource_metrics[0]
    assert (
        next(
            a.value.string_value
            for a in resource.resource.attributes
            if a.key == "service.name"
        )
        == "test.agent"
    )
    return {
        m.name: m.gauge.data_points[0]
        for scope in resource.scope_metrics
        for m in scope.metrics
    }


def test_otlp_protobuf_snapshot_and_zeroing(receiver):
    endpoint, requests = receiver
    publisher = OtlpMetrics(
        "test.agent", "1.10.0", endpoint + "/v1/metrics", interval=3600
    )
    try:
        attrs = {"client": "acme", "site": "headquarters", "host": "gateway-1"}
        publisher.publish({"score": 80, "message_types/IAmRequest": 3}, attrs)
        points = collect(publisher, requests)
        assert points["bacnet_score"].as_double == 80
        assert {
            a.key: a.value.string_value for a in points["bacnet_score"].attributes
        } == attrs
        # A periodic collection continues to report the snapshot between captures.
        assert collect(publisher, requests)["bacnet_score"].as_double == 80
        publisher.publish({"score": 70}, {**attrs, "site": "new-site"})
        points = collect(publisher, requests)
        assert points["bacnet_message_types_iamrequest"].as_double == 0
        assert points["bacnet_score"].as_double == 70
        assert (
            next(
                a.value.string_value
                for a in points["bacnet_score"].attributes
                if a.key == "site"
            )
            == "new-site"
        )
    finally:
        publisher.shutdown()


def test_otlp_standard_environment_endpoint(receiver, monkeypatch):
    endpoint, requests = receiver
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT", endpoint + "/v1/metrics")
    publisher = OtlpMetrics("test.agent", "1.10.0", interval=3600)
    try:
        publisher.publish({"packet_count": 0}, {"host": "gateway"})
        assert collect(publisher, requests)["bacnet_packet_count"].as_double == 0
    finally:
        publisher.shutdown()


def test_invalid_interval():
    with pytest.raises(ValueError):
        OtlpMetrics("test.agent", "1.10.0", interval=0)
