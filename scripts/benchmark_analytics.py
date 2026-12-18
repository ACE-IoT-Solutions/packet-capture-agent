"""Compare decoding paths using an existing capture and a pre-migration checkout.

Install Scapy and BACpypes in the benchmark environment alongside the new agent's
requirements. The old checkout is loaded under a separate package name.
"""

import argparse
import importlib.util
import logging
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "PacketCapture"))
from packet_capture.analytics import process_pcap


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path)
    parser.add_argument(
        "--legacy-package",
        type=Path,
        required=True,
        help="Pre-migration PacketCapture/packet_capture directory",
    )
    parser.add_argument("--runs", type=int, default=3)
    args = parser.parse_args()
    if args.runs < 1:
        parser.error("--runs must be positive")
    spec = importlib.util.spec_from_file_location(
        "legacy_packet_capture",
        args.legacy_package / "__init__.py",
        submodule_search_locations=[str(args.legacy_package)],
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    from legacy_packet_capture.analytics import process_pcap as legacy

    logging.disable(logging.CRITICAL)
    medians = {}
    results = {}
    for name, processor in [("legacy", legacy), ("rust", process_pcap)]:
        processor(str(args.capture), [])  # warmup
        times = []
        for _ in range(args.runs):
            start = time.perf_counter()
            results[name] = processor(str(args.capture), [])
            times.append(time.perf_counter() - start)
        medians[name] = statistics.median(times)
        print(f"{name}: {medians[name]:.6f}s; {results[name]['packet_count']} packets")
    assert results["legacy"]["packet_count"] == results["rust"]["packet_count"], (
        "Packet counts differ"
    )
    assert (
        results["legacy"]["traffic_type_counter"]
        == results["rust"]["traffic_type_counter"]
    ), "Message counts differ"
    print(
        f"Speedup: {medians['legacy'] / medians['rust']:.1f}x; packet and message counts match"
    )


if __name__ == "__main__":
    main()
