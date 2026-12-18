import json

import pytest
from packet_capture.capture_upload import (
    annotation_path,
    load_upload_fields,
    remove_annotations,
    save_annotations,
    upload_fields,
)


def test_annotations_survive_compression_and_restart(tmp_path):
    capture = tmp_path / "capture.pcap"
    annotations = {
        "metadata": {
            "capture": {"interface": "eth0"},
            "analysis": {"status": "completed"},
        },
        "unicast_packet_count": 0,
        "broadcast_packet_count": 4,
    }
    save_annotations(capture, annotations)
    fields = load_upload_fields(str(capture) + ".gz")
    assert json.loads(fields["metadata"]) == annotations["metadata"]
    assert fields["unicast_packet_count"] == "0"
    assert fields["broadcast_packet_count"] == "4"
    assert annotation_path(capture) == annotation_path(str(capture) + ".gz")
    assert not list(tmp_path.glob("*.tmp"))
    remove_annotations(str(capture) + ".gz")
    assert not annotation_path(capture).exists()
    remove_annotations(capture)


@pytest.mark.parametrize(
    "annotations",
    [
        {"metadata": []},
        {"metadata": {"value": float("nan")}},
        {"metadata": {"value": "x" * 65536}},
        {"metadata": {"value": "\0"}},
        {"metadata": {"\0": "value"}},
        {"metadata": {1: "value"}},
        {"unicast_packet_count": -1},
        {"broadcast_packet_count": True},
        {"broadcast_packet_count": 9223372036854775808},
    ],
)
def test_invalid_annotations_do_not_replace_previous_sidecar(tmp_path, annotations):
    capture = tmp_path / "capture.pcap"
    save_annotations(capture, {"metadata": {"original": True}})
    with pytest.raises(ValueError):
        save_annotations(capture, annotations)
    assert json.loads(load_upload_fields(capture)["metadata"]) == {"original": True}


def test_literal_unicode_escape_is_valid_metadata():
    assert json.loads(upload_fields({"metadata": {"note": r"\u0000"}})["metadata"]) == {
        "note": r"\u0000"
    }


@pytest.mark.parametrize(
    "content", ["{bad json", "[]", '{"metadata": {"x": NaN}}', "x" * 262145]
)
def test_bad_sidecar_does_not_block_capture_upload(tmp_path, content):
    capture = tmp_path / "capture.pcap"
    annotation_path(capture).write_text(content)
    assert load_upload_fields(capture) == {}


def test_legacy_capture_has_no_invented_annotations(tmp_path):
    assert load_upload_fields(tmp_path / "old.pcap.gz") == {}
