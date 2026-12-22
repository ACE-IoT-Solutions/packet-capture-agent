# Packet Capture Agent

A VOLTTRON agent that captures BACnet/IP traffic, uploads compressed captures, and
publishes network metrics through OTLP/HTTP and optionally the VOLTTRON bus.
Packet decoding and aggregate counters use the Rust `ot-pcap-processor` library's
native Python bindings. Capture scheduling and upload behavior remain in VOLTTRON.

## Install

Use Python 3.9 or newer. Install the agent in the VOLTTRON environment:

```sh
vctl install PacketCapture --agent-config PacketCapture/packet_capture/config --start
```

The agent requires `ot-pcap-processor>=0.8.0,<0.9.0`, which provides native Python
bindings, decoded Who-Is instance ranges, and BACnet 2024 service names. Earlier CLI-only PyPI releases cannot
be used. For a source install, use a v0.8.0 checkout in the same environment before installing the agent:

```sh
python -m pip install /path/to/ot-pcap-processor
```

Published wheels require no Rust toolchain. Building the processor from source
requires Rust 1.96.1 or newer. `tcpdump` and its capture permissions are still required.
Scapy, BACpypes, networkx, and pyvis are no longer agent dependencies.

## Configuration

Store configuration with:

```sh
vctl config store <agent_vip_identity> config <config_file> --json
```

Example:

```json
{
  "capture_duration": 300,
  "capture_interval": 3600,
  "upload_interval": 60,
  "interface": "eth0",
  "capture_path": "/var/lib/volttron/packet_captures",
  "protocol": "UDP",
  "ports": [47808, 47809],
  "jwt": "your_api_key",
  "gateway": "gateway-slug",
  "client": "acme",
  "site": "headquarters",
  "analytics_enabled": true,
  "publish_to_volttron": false,
  "analytics_topic_prefix": null,
  "otlp_metrics_endpoint": "http://localhost:4318/v1/metrics",
  "otlp_export_interval": 30
}
```

| Setting | Default | Meaning |
| --- | --- | --- |
| `capture_duration` | 300 | Capture length in seconds |
| `capture_interval` | 3600 | Seconds between captures |
| `upload_interval` | 60 | Seconds between upload checks |
| `interface` | null | Interface passed to tcpdump; null uses its default |
| `capture_path` | `/var/lib/volttron/packet_captures` | Capture storage directory |
| `protocol` | `UDP` | Capture protocol |
| `ports` | 47808 | Capture ports and ports recognized as BACnet by the Rust decoder |
| `jwt` | null | Upload API bearer token; also read from ace-agent.config |
| `gateway` | null | Gateway slug in the upload URL |
| `client`, `site` | `client`, `site` | Metric labels and VOLTTRON topic components |
| `analytics_enabled` | true | Analyze completed captures before compression |
| `publish_to_volttron` | false | Also publish metrics on the message bus |
| `analytics_topic_prefix` | `/{client}/{site}/net-stats` | Topic prefix |
| `otlp_metrics_endpoint` | null | Full OTLP/HTTP metrics URL; null uses standard OTEL environment configuration |
| `otlp_export_interval` | 30 | Positive export interval in seconds |

Uploads use `/api/gateways/{gateway}/pcap` at the `url` in
`/var/lib/volttron/ace-agent.config`. Host labels use the gateway name from that
file, with underscores replaced by hyphens, or the system hostname.

## Metrics

OTLP/HTTP export was introduced in 1.9.0. This release retains it, supports endpoint
and interval updates through the config store, and removes obsolete Prometheus
settings from the sample configuration. There is no metrics HTTP listener or
node_exporter textfile. The default receiver is `http://localhost:4318/v1/metrics`.
With a null endpoint, the exporter honors `OTEL_EXPORTER_OTLP_METRICS_ENDPOINT` or
`OTEL_EXPORTER_OTLP_ENDPOINT`, plus standard OTEL headers and TLS settings.

Metrics retain the `bacnet_` prefix and `client`, `site`, and `host` labels.
The SDK normalizes instrument names to lowercase. Slash-separated topic names
become underscore-separated OTLP names. Each completed capture replaces the gauge
snapshot, which is exported repeatedly between captures. Previously observed
message and destination types absent from the next capture become zero.

Published values include:

- `score`, `broadcast_ratio`, `local_broadcast_ratio`, `remote_station_ratio`,
  `whois_ratio`, `prop_acked_ratio`, and `props_acked_ratio`.
- `packet_count`, `device_count`, and `message_types/{type}`.
- `destination_types/{type}` for local/global/remote broadcasts and local/remote stations.
- `malformed_packet_count`, `skipped_frame_count`, and `capture_stopped_early`.

Optional VOLTTRON topics follow `{analytics_topic_prefix}/{gateway_name}/{metric}`.
The common discovery, Read Property, and Read Property Multiple names are preserved.
Less common message types use the Rust decoder's native BACnet 2024 service names.
Segmented request/response fragments retain native names ending in `_fragment`;
they contribute to packet counts but not complete request/ACK counts or ACK ratios.

## Capture upload metadata

New captures send these multipart fields to Flightdeck alongside `file`:

- `metadata`: a JSON object (within the API's 64 KiB limit) with `schema_version`,
  agent version, capture interface/protocol/ports/filter, precise UTC start/end
  times, requested and actual durations, and whether tcpdump exited cleanly.
- `unicast_packet_count` and `broadcast_packet_count`: counts for this capture,
  including zero, when analysis succeeds.

`metadata.analysis` contains the processor name/version, analysis status, count
scope, health scores, packet/device totals, and malformed/partial-capture diagnostics.
The packet counts describe **decoded BACnet/IP logical destinations**. Local and
remote stations count as unicast; local, remote, and global BACnet broadcasts count
as broadcast, including broadcasts carried by a BBMD in an IP unicast packet.
Non-BACnet traffic and undecodable frames are excluded. Partial analysis is marked
`partial`; its counts describe only the PDUs that were decoded.

When analysis is disabled or fails, capture settings/timing are still supplied,
with analysis status `disabled` or `failed`; packet count fields are omitted.
No credentials, bearer tokens, or upload URLs are included in metadata.

Annotations are saved atomically beside the file as `<capture>.pcap.metadata.json`
before the complete gzip file becomes visible to uploads. The sidecar survives
retries and agent restarts and is removed with the file after a successful HTTP 201
response. Existing queued captures without sidecars upload as before, without
invented metadata from current settings. Unreadable or invalid sidecars produce a
warning and fall back to a file-only upload. Capture filename collisions are skipped
to preserve queued bytes and their annotations.

## Migration behavior

The Rust reader supports PCAP and PCAPNG and does not retain individual packets.
Analysis runs in a worker thread so capture, upload, and VOLTTRON greenlets stay
responsive. Empty captures publish a complete zero snapshot. Invalid file headers
fail analysis without replacing the last successful snapshot. Recoverable malformed
records are skipped; diagnostics mark captures that could only be read partially.

The health scoring formula is retained. With ot-pcap-processor 0.7.0, the
additional global-Who-Is penalty again uses the original explicit instance range
0–4194303, independently of local, remote, or global destination addressing.
Unbounded, limited-range, and malformed Who-Is requests do not trigger that extra
penalty. This replaces the destination-based workaround used with processor 0.6.0.
Device discovery follows the Rust analyzer's device-ID deduplication. Segmented
APDUs are classified without reassembly and counted separately from complete
requests and responses; decoder differences can change counts for
malformed or previously unsupported traffic.

## Development and performance

```sh
python -m pip install -r PacketCapture/requirements.txt pytest gevent
python -m pytest -q
```

The tests build synthetic PCAP/PCAPNG fixtures and send actual OTLP protobuf requests
to a local HTTP receiver; they do not need VOLTTRON or capture privileges.

To compare against a pre-migration checkout, also install Scapy and BACpypes in the
benchmark environment:

```sh
python scripts/benchmark_analytics.py /path/to/sample.pcap \
  --legacy-package /path/to/old/PacketCapture/packet_capture
```

On a local 6,680-packet BACnet sample, three measured runs after a warmup had median
analysis times of approximately 0.818 s (legacy) and 0.039 s (Rust), about 21× faster.
These times include the Python compatibility adapter, exclude export and capture,
and depend on the workload and host. The benchmark asserts matching packet and
message counts; it does not claim identical health scores or malformed-frame handling.
Processor 0.8.0 names additional services and separates fragments, so captures with
these messages can fail the legacy message-count comparison even when packet totals
match. The timing above records the earlier 0.7.0 comparison.

## Version History

- 1.10.1:
  - Upgrade ot-pcap-processor to >=0.8.0,<0.9.0 for BACnet 2024 service names.
  - Retain native names for additional unconfirmed services and segmented fragments.
  - Keep segmented request/ACK fragments out of complete-message success ratios.

- 1.10.0:
  - Send durable per-capture metadata and BACnet unicast/broadcast counts to Flightdeck.
  - Publish gzip files atomically so uploads cannot read incomplete captures.
  - Use ot-pcap-processor native Rust decoding and aggregation in a worker thread.
  - Recognize configured BACnet ports and PCAPNG captures.
  - Configure OTLP endpoint and export interval; atomically replace gauge snapshots.
  - Fix empty-capture scores and zero stale message counts after each capture.
  - Add malformed/partial-capture diagnostics; use processor 0.7.0 Who-Is bounds to preserve legacy scoring.

- 1.9.4:
  - Add 0–15 seconds of random jitter to the five-minute upload timeout cooldown
- 1.9.3:
  - Pause uploads for five minutes after a request timeout before allowing periodic retries
- 1.9.2:
  - Add a 15-second upload request timeout so stalled connections release the upload lock and allow periodic retries
- 1.9.1:
  - Execute tcpdump command directly without going through a shell
- 1.9.0:
  - Replace prometheus_client HTTP pull server with OTLP push to Alloy (http://localhost:4318/v1/metrics)
  - No longer requires port 8001 to be open
  - Explicitly publish metrics for numerous bacnet message types
  - Add label for "host" instead of "gateway"
- 1.8.0: 
  - Update agent health status if tcpdump command fails
  - Expose metrics to prometheus server instead of writing to a file
- 1.7.5: Fix packet capture uploads when hostname doesn't match gateway slug
- 1.7.4: rate limit uploading to API by 2 seconds between uploads
- 1.7.3:
  - added handling for empty capture files
- 1.7.2: 
  - Properly handle errors making post request
  - Formatting changes
  - Retrieve upload URL from ace-agent.config
- 1.7.1: Fixed file name when uploading to API
- 1.7.0: Removed capture lock to enable simultaneous captures, added file cleanup, refactors, upload error handling bug
- 1.6.8: Assigned prometheus types appropriately
- 1.6.7: Improved error handling for config store updates and api key expiration
- 1.6.6: Added sigint for stopping timedout captures
- 1.6.5: Allowed setup with no interface specified
- 1.6.4: Fixed handling of periods with no packets captured
- 1.6.3: Updated default config
- 1.6.2: Fixed typo in health subsystem calls
- 1.6.1: Loads ace-agent.config for default configuration
- 1.6.0: Refactored to use scapy instead of pyshark for packet processing
- 1.5.0: Added client and site identifiers for better metrics organization and topic generation
- 1.4.1: Updated to use prometheus_client library for proper metrics formatting
- 1.4.0: Added Prometheus metrics support and made VOLTTRON publishing optional
- 1.3.2: Added helper method for publishing metrics
- 1.3.1: Integrated analytics directly into agent code
- 1.3.0: Added packet analytics processing and data bus publication
- 1.2.1: Added Config Store support
- 1.1.1: Added offline capture
- 1.0.0: Initial release
