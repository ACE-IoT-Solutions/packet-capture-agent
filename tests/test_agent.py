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
        "packet.agent", "1.10.0", "http://collector:4318/v1/metrics", 60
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
