"""OpenTelemetry tracing setup for distributed multi-agent observability."""

from __future__ import annotations

from dataclasses import dataclass

from opentelemetry import trace
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import ReadableSpan, TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter


@dataclass
class TelemetryRuntime:
    provider: TracerProvider
    tracer: trace.Tracer
    exporter: InMemorySpanExporter

    def finished_spans(self) -> list[ReadableSpan]:
        return list(self.exporter.get_finished_spans())

    def summary(self) -> list[dict]:
        rows: list[dict] = []
        for span in self.finished_spans():
            duration_ms = 0
            if span.start_time and span.end_time:
                duration_ms = round((span.end_time - span.start_time) / 1_000_000)
            rows.append(
                {
                    "name": span.name,
                    "duration_ms": duration_ms,
                    "attributes": dict(span.attributes or {}),
                }
            )
        return rows

    def clear(self) -> None:
        self.exporter.clear()


def create_telemetry(service_name: str = "foundry-pr-review-agents") -> TelemetryRuntime:
    """Create an isolated OpenTelemetry TracerProvider with an in-memory span collector."""
    exporter = InMemorySpanExporter()
    provider = TracerProvider(resource=Resource.create({"service.name": service_name}))
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    tracer = provider.get_tracer(service_name)
    return TelemetryRuntime(provider=provider, tracer=tracer, exporter=exporter)
