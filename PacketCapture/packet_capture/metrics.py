"""Periodic OTLP export of the latest completed capture's gauge values."""

from threading import RLock

from opentelemetry.exporter.otlp.proto.http.metric_exporter import OTLPMetricExporter
from opentelemetry.metrics import Observation
from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.metrics.export import PeriodicExportingMetricReader
from opentelemetry.sdk.resources import Resource


class OtlpMetrics:
    def __init__(self, service_name, version, endpoint=None, interval=30):
        if interval <= 0:
            raise ValueError("otlp_export_interval must be positive")
        exporter = OTLPMetricExporter(**({"endpoint": endpoint} if endpoint else {}))
        reader = PeriodicExportingMetricReader(
            exporter, export_interval_millis=interval * 1000
        )
        self.provider = MeterProvider(
            metric_readers=[reader],
            resource=Resource.create({"service.name": service_name}),
        )
        self.meter = self.provider.get_meter("ace.packet_capture", version=version)
        self._lock = RLock()
        self._values = {}
        self._instruments = {}

    def _observe(self, name):
        def callback(options):
            with self._lock:
                point = self._values.get(name)
            if point is not None:
                value, attributes = point
                yield Observation(value, attributes)

        return callback

    def publish(self, values, attributes):
        """Replace the snapshot atomically; absent message types become zero.

        Re-export gauges between captures so existing dashboards retain data.
        All attributes change together when the agent's site or host changes.
        """
        values = {
            "bacnet_" + name.replace("/", "_"): float(value)
            for name, value in values.items()
        }
        with self._lock:
            for name in values:
                if name not in self._instruments:
                    self._instruments[name] = self.meter.create_observable_gauge(
                        name,
                        callbacks=[self._observe(name)],
                    )
            self._values = {
                name: (values.get(name, 0.0), dict(attributes))
                for name in self._instruments
            }

    def shutdown(self):
        self.provider.shutdown()
