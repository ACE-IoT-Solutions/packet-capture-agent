"""Durable per-capture annotations for Flightdeck multipart uploads."""

import json
import logging
import os
import tempfile
from pathlib import Path

_log = logging.getLogger(__name__)
MAX_METADATA_BYTES = 65536
MAX_PACKET_COUNT = 9223372036854775807


def annotation_path(capture_path):
    """Use the same sidecar before and after gzip compression."""
    path = str(capture_path)
    if path.endswith(".gz"):
        path = path[:-3]
    return Path(path + ".metadata.json")


def upload_fields(annotations):
    """Encode only fields accepted by the capture endpoint, preserving zero."""
    if not isinstance(annotations, dict):
        raise ValueError("Capture annotations must be an object")
    fields = {}
    if "metadata" in annotations:
        metadata = annotations["metadata"]
        if not isinstance(metadata, dict):
            raise ValueError("Capture metadata must be an object")
        encoded = json.dumps(metadata, allow_nan=False, ensure_ascii=False)
        if len(encoded.encode("utf-8")) > MAX_METADATA_BYTES:
            raise ValueError("Capture metadata exceeds Flightdeck's 64 KiB limit")
        # PostgreSQL JSONB cannot store NUL characters, including in keys.
        pending = [metadata]
        while pending:
            item = pending.pop()
            if isinstance(item, dict):
                if any(not isinstance(key, str) or "\x00" in key for key in item):
                    raise ValueError(
                        "Capture metadata keys must be strings without NUL"
                    )
                pending.extend(item.values())
            elif isinstance(item, (list, tuple)):
                pending.extend(item)
            elif isinstance(item, str) and "\x00" in item:
                raise ValueError("Capture metadata contains a NUL character")
        fields["metadata"] = encoded
    for name in ("unicast_packet_count", "broadcast_packet_count"):
        if name in annotations:
            value = annotations[name]
            if type(value) is not int or not 0 <= value <= MAX_PACKET_COUNT:
                raise ValueError(f"Invalid {name}")
            fields[name] = str(value)
    return fields


def save_annotations(capture_path, annotations):
    """Publish the sidecar atomically before the compressed file is uploadable."""
    upload_fields(annotations)
    path = annotation_path(capture_path)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            prefix=path.name + ".",
            suffix=".tmp",
            delete=False,
        ) as stream:
            temporary = stream.name
            json.dump(annotations, stream, allow_nan=False, ensure_ascii=False)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if temporary is not None and os.path.exists(temporary):
            os.remove(temporary)


def load_upload_fields(capture_path):
    """Legacy captures have no annotations; invalid sidecars do not block bytes."""
    path = annotation_path(capture_path)
    try:
        # Bound reads even if a sidecar was damaged or changed outside the agent.
        with path.open("r", encoding="utf-8") as stream:
            data = stream.read(MAX_METADATA_BYTES * 4 + 1)
        if len(data) > MAX_METADATA_BYTES * 4:
            raise ValueError("Capture annotation file is too large")
        return upload_fields(json.loads(data))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError, TypeError, RecursionError) as exc:
        _log.warning(
            "Uploading %s without unreadable annotations: %s", capture_path, exc
        )
        return {}


def remove_annotations(capture_path):
    """Remove only the sidecar belonging to a successfully uploaded/deleted file."""
    try:
        annotation_path(capture_path).unlink()
    except FileNotFoundError:
        pass
    except OSError as exc:
        _log.warning("Could not remove annotations for %s: %s", capture_path, exc)
