#!/usr/bin/env python3
"""Assert a rendered ferrum-mesh chart keeps one metrics Service per scraped Deployment.

Issue #7638: a whitespace-trimmed `---` in metrics-servicemonitor.yaml glued the
ServiceMonitor document onto the last Service's `protocol: TCP` scalar, so
`helm template` succeeded while Kubernetes silently dropped that Service and
Prometheus found no target. Line-oriented greps for `kind:` cannot see that;
this parses the rendered stream document by document.

Usage: check_mesh_metrics_services.py RENDERED.yaml SERVICE_NAME [SERVICE_NAME ...]
"""

from __future__ import annotations

import sys
from pathlib import Path

import yaml


MAX_RENDERED_BYTES = 16 * 1024 * 1024
SERVICE_MONITOR_NAME = "ferrum-mesh-metrics"
METRICS_COMPONENT = "mesh-metrics"


def fail(message: str) -> None:
    raise SystemExit(f"::error::{message}")


def load_documents(path: Path) -> list[dict]:
    if path.stat().st_size > MAX_RENDERED_BYTES:
        fail(f"{path} exceeds the {MAX_RENDERED_BYTES}-byte validation limit")
    try:
        with path.open(encoding="utf-8") as handle:
            documents = list(yaml.safe_load_all(handle))
    except yaml.YAMLError as error:
        fail(f"{path}: rendered chart is not valid YAML: {error}")
    return [doc for doc in documents if isinstance(doc, dict)]


def main(argv: list[str]) -> None:
    if len(argv) < 3:
        fail("usage: check_mesh_metrics_services.py RENDERED.yaml SERVICE_NAME [...]")
    path = Path(argv[1])
    expected = sorted(argv[2:])
    documents = load_documents(path)

    metrics_services = {}
    for doc in documents:
        metadata = doc.get("metadata") or {}
        labels = metadata.get("labels") or {}
        if doc.get("kind") == "Service" and labels.get("app.kubernetes.io/component") == METRICS_COMPONENT:
            metrics_services[metadata.get("name")] = doc
    if sorted(metrics_services) != expected:
        fail(
            f"{path}: metrics Services {sorted(metrics_services)} != expected {expected} "
            "(a Service document was lost or merged into its neighbour)"
        )
    for name, service in metrics_services.items():
        ports = (service.get("spec") or {}).get("ports") or []
        if not ports or any(port.get("protocol") != "TCP" for port in ports):
            fail(f"{path}: metrics Service {name} must expose only TCP ports, got {ports}")

    monitors = [
        (doc.get("metadata") or {}).get("name")
        for doc in documents
        if doc.get("kind") == "ServiceMonitor"
    ]
    if monitors != [SERVICE_MONITOR_NAME]:
        fail(f"{path}: expected exactly one ServiceMonitor {SERVICE_MONITOR_NAME}, got {monitors}")
    print(f"{path}: metrics Services {expected} and ServiceMonitor {SERVICE_MONITOR_NAME} present")


if __name__ == "__main__":
    main(sys.argv)
