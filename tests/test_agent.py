"""Exercise orchestration against a stub VOLTTRON boundary and real gevent/Rust."""

import importlib
import json
import sys
import types
from unittest.mock import Mock

import gevent
import gevent.lock
import pytest
from conftest import bacnet_frame, write_pcap


@pytest.fixture
def agent_module(monkeypatch):
    names = [
        "volttron",
        "volttron.platform",
        "volttron.platform.agent",
        "volttron.platform.agent.utils",
        "volttron.platform.messaging",
        "volttron.platform.messaging.health",
        "volttron.platform.vip",
        "volttron.platform.vip.agent",
    ]
    modules = {name: types.ModuleType(name) for name in names}
    modules["volttron.platform.agent.utils"].setup_logging = lambda: None
    modules["volttron.platform.messaging.health"].STATUS_BAD = "BAD"
    modules["volttron.platform.messaging.health"].STATUS_GOOD = "GOOD"
    modules["volttron.platform.vip.agent"].Agent = object
    modules["volttron.platform.vip.agent"].Core = types.SimpleNamespace(
        receiver=lambda event: lambda method: method,
    )
    for name, module in modules.items():
        monkeypatch.setitem(sys.modules, name, module)
        parent, _, child = name.rpartition(".")
        if parent in modules:
            setattr(modules[parent], child, module)
    monkeypatch.setitem(sys.modules, "grequests", types.ModuleType("grequests"))
    monkeypatch.setitem(sys.modules, "volttron.platform.jsonapi", json)
    modules["volttron.platform"].jsonapi = json
    sys.modules.pop("packet_capture.agent", None)
    module = importlib.import_module("packet_capture.agent")
    yield module
    sys.modules.pop("packet_capture.agent", None)


def make_agent(module):
    agent = module.PacketCapture.__new__(module.PacketCapture)
    agent.analytics_lock = gevent.lock.BoundedSemaphore()
    agent.broadcast_addrs = []
    agent.ports = [47809]
    agent.client, agent.site, agent.gateway_name = "acme", "hq", "gateway-1"
    agent._otlp_publisher = Mock()
    agent._metric_snapshot = {}
    agent.otlp_metrics_endpoint = None
    agent.otlp_export_interval = 30
    agent.publish_to_volttron = True
    agent.analytics_topic_prefix = "/acme/hq/net-stats"
    agent.vip = types.SimpleNamespace(pubsub=Mock())
    agent.core = types.SimpleNamespace(identity="packet.agent")
    return agent


def test_native_analysis_publishes_complete_capture(agent_module, tmp_path):
    agent = make_agent(agent_module)
    path = write_pcap(tmp_path / "custom.pcap", [bacnet_frame(port=47809)])
    agent.process_analytics(path)
    values, attrs = agent._otlp_publisher.publish.call_args.args
    assert values["packet_count"] == 1
    assert values["message_types/WhoIsRequest"] == 1
    assert values["message_types/ReadPropertyACK"] == 0
    assert attrs == {"client": "acme", "site": "hq", "host": "gateway-1"}
    agent.vip.pubsub.publish.assert_any_call(
        "pubsub", "/acme/hq/net-stats/gateway-1/packet_count", 1
    )
    agent.process_analytics(write_pcap(tmp_path / "empty.pcap", []))
    assert agent._metric_snapshot["score"] == 0
    assert agent._metric_snapshot["broadcast_ratio"] == 0


def test_bad_capture_retains_previous_snapshot(agent_module, tmp_path):
    agent = make_agent(agent_module)
    agent._metric_snapshot = {"score": 80}
    with pytest.raises(OSError):
        agent.process_analytics(str(tmp_path / "missing.pcap"))
    assert agent._metric_snapshot == {"score": 80}
    agent._otlp_publisher.publish.assert_not_called()


def test_endpoint_reconfiguration_keeps_snapshot(agent_module, monkeypatch):
    agent = make_agent(agent_module)
    previous = agent._otlp_publisher
    agent._metric_snapshot = {"score": 80}
    constructor = Mock()
    monkeypatch.setattr(agent_module, "OtlpMetrics", constructor)
    agent._configure_otlp("http://collector:4318/v1/metrics", 60)
    constructor.assert_called_once_with(
        "packet.agent", agent_module.__version__, "http://collector:4318/v1/metrics", 60
    )
    previous.shutdown.assert_called_once()
    constructor.return_value.publish.assert_called_once_with(
        {"score": 80},
        {"client": "acme", "site": "hq", "host": "gateway-1"},
    )


def test_analysis_does_not_block_gevent_hub(agent_module, monkeypatch):
    agent = make_agent(agent_module)
    from gevent import monkey

    sleep = monkey.get_original("time", "sleep")

    def slow_analysis(*args):
        sleep(0.05)
        raise OSError("delayed failure")

    monkeypatch.setattr(agent_module, "process_pcap", slow_analysis)
    ticks = []
    heartbeat = gevent.spawn(
        lambda: [gevent.sleep(0.005) or ticks.append(1) for _ in range(3)]
    )
    with pytest.raises(OSError):
        agent.process_analytics("unused")
    assert heartbeat.ready()
    assert len(ticks) == 3


def test_per_capture_counts_include_all_bacnet_broadcast_destinations(
    agent_module, tmp_path
):
    agent = make_agent(agent_module)
    path = write_pcap(
        tmp_path / "mixed.pcap",
        [
            bacnet_frame(port=47809, function=10, destination="10.0.0.2"),
            bacnet_frame(port=47809),
            bacnet_frame(port=47809, npdu=b"\x01\x20\xff\xff\x00\xff"),
            bacnet_frame(port=47809, npdu=b"\x01\x20\x00\x7b\x00\xff"),
        ],
    )
    result = agent.process_analytics(path)
    assert result["unicast_packet_count"] == 1
    assert result["broadcast_packet_count"] == 3
    assert result["analysis"]["metrics"]["packet_count"] == 4
    assert (
        result["analysis"]["packet_count_scope"]
        == "decoded_bacnet_ip_logical_destinations"
    )


def setup_upload_agent(module, tmp_path):
    agent = make_agent(module)
    agent.upload_lock = gevent.lock.BoundedSemaphore()
    agent.upload_retry_after = 0
    agent.get_agent_data_path = lambda: str(tmp_path)
    agent.get_api_url = lambda: "http://flightdeck/api/gateways/edge/pcap"
    agent.api_url = "http://flightdeck"
    agent.api_key = "test-token"
    agent.vip.health = Mock()
    return agent


@pytest.mark.parametrize("status", [None, 400, 401, 500, 201])
def test_upload_sends_annotations_and_retains_them_until_success(
    agent_module, monkeypatch, tmp_path, status
):
    from email import policy
    from email.parser import BytesParser

    import requests
    from packet_capture.capture_upload import annotation_path, save_annotations

    agent = setup_upload_agent(agent_module, tmp_path)
    agent.update_api_key_from_config = lambda: False
    capture = tmp_path / "edge_2026-12-18T01-00-00_2026-12-18T01-05-00.pcap.gz"
    capture.write_bytes(b"complete-gzip-payload")
    annotations = {
        "metadata": {"capture": {"interface": "eth0"}},
        "unicast_packet_count": 0,
        "broadcast_packet_count": 7,
    }
    save_annotations(capture, annotations)
    original_sidecar = annotation_path(capture).read_bytes()
    prepared = []

    def post(url, **kwargs):
        kwargs.pop("timeout")
        prepared.append(requests.Request("POST", url, **kwargs).prepare())
        return prepared[-1]

    monkeypatch.setattr(agent_module.grequests, "post", post, raising=False)
    monkeypatch.setattr(
        agent_module.grequests,
        "map",
        lambda *a, **kw: [
            None
            if status is None
            else types.SimpleNamespace(status_code=status, text="response")
        ],
        raising=False,
    )
    monkeypatch.setattr(agent_module.gevent, "sleep", lambda seconds: None)
    # Upload-time settings and live metrics must not replace the saved annotation.
    agent.interface = "changed-interface"
    agent._metric_snapshot = {"packet_count": 999}
    agent.upload_to_api()
    request = prepared[0]
    message = BytesParser(policy=policy.default).parsebytes(
        ("Content-Type: " + request.headers["Content-Type"] + "\r\n\r\n").encode()
        + request.body
    )
    parts = {
        p.get_param("name", header="content-disposition"): p
        for p in message.iter_parts()
    }
    assert parts["file"].get_filename() == capture.name
    assert parts["file"].get_payload(decode=True) == b"complete-gzip-payload"
    assert (
        json.loads(parts["metadata"].get_payload(decode=True))
        == annotations["metadata"]
    )
    assert parts["unicast_packet_count"].get_payload(decode=True) == b"0"
    assert parts["broadcast_packet_count"].get_payload(decode=True) == b"7"
    assert request.headers["Authorization"] == "Bearer test-token"
    if status == 201:
        assert not capture.exists()
        assert not annotation_path(capture).exists()
    else:
        assert capture.exists()
        assert annotation_path(capture).read_bytes() == original_sidecar


def test_legacy_file_only_upload(agent_module, monkeypatch, tmp_path):
    agent = setup_upload_agent(agent_module, tmp_path)
    capture = tmp_path / "legacy.pcap.gz"
    capture.write_bytes(b"legacy")
    post = Mock()
    monkeypatch.setattr(agent_module.grequests, "post", post, raising=False)
    monkeypatch.setattr(
        agent_module.grequests,
        "map",
        lambda *a, **kw: [types.SimpleNamespace(status_code=201, text="ok")],
        raising=False,
    )
    monkeypatch.setattr(agent_module.gevent, "sleep", lambda seconds: None)
    agent.upload_to_api()
    assert post.call_args.kwargs["data"] == {}
    assert not capture.exists()


def test_compression_exposes_only_complete_gzip(agent_module, monkeypatch, tmp_path):
    import gzip

    from packet_capture.capture_upload import load_upload_fields, save_annotations

    agent = make_agent(agent_module)
    capture = tmp_path / "capture.pcap"
    capture.write_bytes(b"pcap contents" * 100)
    save_annotations(capture, {"metadata": {"capture": {"interface": "eth0"}}})
    original = agent_module.shutil.copyfileobj

    def copy(source, destination):
        assert not list(tmp_path.glob("*.pcap.gz"))
        return original(source, destination)

    monkeypatch.setattr(agent_module.shutil, "copyfileobj", copy)
    agent.compress_capture_file(str(capture))
    assert (
        gzip.decompress((tmp_path / "capture.pcap.gz").read_bytes())
        == b"pcap contents" * 100
    )
    assert not capture.exists()
    assert (
        json.loads(load_upload_fields(str(capture) + ".gz")["metadata"])["capture"][
            "interface"
        ]
        == "eth0"
    )
    assert not list(tmp_path.glob("*.tmp"))


@pytest.mark.parametrize("analysis_status", ["completed", "disabled", "failed"])
def test_capture_saves_original_settings_and_analysis_before_compression(
    agent_module,
    monkeypatch,
    tmp_path,
    analysis_status,
):
    from packet_capture.capture_upload import load_upload_fields

    agent = make_agent(agent_module)
    agent.capture_duration = 1
    agent.interface = "eth0"
    agent.protocol = "UDP"
    agent.analytics_enabled = analysis_status != "disabled"
    agent.captures = {}
    agent.vip.health = Mock()
    agent.core.schedule = Mock()
    agent.check_free_space = lambda: True
    capture = tmp_path / "edge_2026-12-18T01-00-00_2026-12-18T01-01-00.pcap"
    agent.get_capture_path = lambda time: str(capture)
    calls = []

    def popen(*, args, **kwargs):
        assert args[args.index("-i") + 1] == "eth0"
        write_pcap(capture, [bacnet_frame(port=47809)])

        def wait(**kwargs):
            # A config update during capture must not describe this file.
            agent.interface = "eth9"
            agent.ports = [47808]
            return 0

        return types.SimpleNamespace(send_signal=Mock(), wait=wait)

    monkeypatch.setattr(agent_module.subprocess, "Popen", popen)
    monkeypatch.setattr(agent_module.gevent, "sleep", lambda seconds: None)
    original = agent.process_analytics

    def analyze(path, **kwargs):
        calls.append(kwargs)
        if analysis_status == "failed":
            raise ValueError("test analysis failure")
        return original(path, **kwargs)

    agent.process_analytics = analyze
    agent.packet_capture()
    assert (tmp_path / (capture.name + ".gz")).exists()
    fields = load_upload_fields(str(capture) + ".gz")
    metadata = json.loads(fields["metadata"])
    assert metadata["capture"]["interface"] == "eth0"
    assert metadata["capture"]["ports"] == [47809]
    assert metadata["capture"]["completed_cleanly"] is True
    assert metadata["capture"]["started_at"] <= metadata["capture"]["ended_at"]
    assert metadata["agent"]["version"] == agent_module.__version__
    assert metadata["analysis"]["status"] == analysis_status
    if analysis_status == "completed":
        assert fields["unicast_packet_count"] == "0"
        assert fields["broadcast_packet_count"] == "1"
        assert metadata["analysis"]["processor_version"]
    else:
        assert "unicast_packet_count" not in fields
        assert "broadcast_packet_count" not in fields
    assert calls == (
        [] if analysis_status == "disabled" else [{"bacnet_ports": [47809]}]
    )


def test_cleanup_does_not_compress_capture_awaiting_annotations(agent_module, tmp_path):
    agent = make_agent(agent_module)
    capture = tmp_path / "edge_2026-12-18T01-00-00_2026-12-18T01-01-00.pcap"
    write_pcap(capture, [bacnet_frame()])
    agent.get_agent_data_path = lambda: str(tmp_path)
    agent.captures = {str(capture): Mock()}
    agent.compress_capture_file = Mock()
    agent._cleanup_files()
    agent.compress_capture_file.assert_not_called()
    assert capture.exists()


def test_compression_failure_retains_source_and_metadata(
    agent_module, monkeypatch, tmp_path
):
    from packet_capture.capture_upload import load_upload_fields, save_annotations

    agent = make_agent(agent_module)
    capture = tmp_path / "capture.pcap"
    capture.write_bytes(b"original capture")
    save_annotations(capture, {"metadata": {"capture": {"interface": "eth0"}}})
    monkeypatch.setattr(
        agent_module.shutil, "copyfileobj", Mock(side_effect=OSError("disk full"))
    )
    with pytest.raises(OSError):
        agent.compress_capture_file(str(capture))
    assert capture.read_bytes() == b"original capture"
    assert load_upload_fields(capture)["metadata"]
    assert not list(tmp_path.glob("*.pcap.gz"))
    assert not list(tmp_path.glob("*.tmp"))


def test_capture_collision_does_not_replace_queued_file_or_metadata(
    agent_module, tmp_path
):
    from packet_capture.capture_upload import annotation_path, save_annotations

    agent = make_agent(agent_module)
    capture = tmp_path / "edge_2026-12-18T01-00-00_2026-12-18T01-05-00.pcap"
    compressed = tmp_path / (capture.name + ".gz")
    compressed.write_bytes(b"queued capture")
    save_annotations(capture, {"metadata": {"original": True}})
    original_metadata = annotation_path(capture).read_bytes()
    agent.captures = {}
    agent.check_free_space = lambda: True
    agent.get_capture_path = lambda timestamp: str(capture)
    agent.packet_capture()
    assert compressed.read_bytes() == b"queued capture"
    assert annotation_path(capture).read_bytes() == original_metadata


def test_ack_fragments_publish_separately_in_metrics_and_upload_metadata(
    agent_module, tmp_path
):
    agent = make_agent(agent_module)
    frames = [
        bacnet_frame(b"\x00\x05\x01\x0c", port=47809),
        bacnet_frame(b"\x3c\x01\x00\x01\x0c", port=47809),
        bacnet_frame(b"\x38\x01\x01\x01\x0c", port=47809),
    ]
    annotation = agent.process_analytics(
        write_pcap(tmp_path / "fragments.pcap", frames)
    )
    values = agent._metric_snapshot
    assert values["message_types/ReadPropertyRequest"] == 1
    assert values["message_types/ReadPropertyACK"] == 0
    assert values["message_types/read_property_response_fragment"] == 2
    assert values["prop_acked_ratio"] == 0
    assert annotation["analysis"]["metrics"]["prop_acked_ratio"] == 0
    assert annotation["analysis"]["processor_version"].startswith("0.8.")
    assert (
        annotation["unicast_packet_count"] + annotation["broadcast_packet_count"] == 3
    )
