import socket
import struct

import pytest
from conftest import bacnet_frame, write_pcap, write_pcapng
from packet_capture.analytics import generate_scores, process_pcap


def scores(result):
    return generate_scores(
        result["traffic_counter"],
        result["traffic_type_counter"],
        result["dest_type_counter"],
        result["global_whois"],
    )


@pytest.mark.parametrize("writer", [write_pcap, write_pcapng])
def test_native_decode_and_dashboard_names(tmp_path, writer):
    request = bacnet_frame(
        b"\x00\x05\x01\x0c\x0c\x02\x00\x00\x01\x19\x55",
        function=10,
        destination="10.0.0.2",
    )
    ack = bacnet_frame(
        b"\x30\x01\x0c\x0c\x02\x00\x00\x01\x19\x55\x3e\x44\x42\x00\x00\x00\x3f",
        function=10,
        destination="10.0.0.2",
    )
    p = writer(tmp_path / "capture.pcap", [bacnet_frame(), request, ack])
    result = process_pcap(p, [])
    assert result["packet_count"] == 3
    assert result["traffic_type_counter"] == {
        "WhoIsRequest": 1,
        "ReadPropertyRequest": 1,
        "ReadPropertyACK": 1,
    }
    assert result["dest_type_counter"] == {"LocalBroadcast": 1, "LocalStation": 2}
    assert scores(result)["prop_acked_ratio"] == 1
    assert scores(result)["broadcast_ratio"] == pytest.approx(1 / 3)


def test_empty_capture_has_complete_zero_scores(tmp_path):
    result = process_pcap(write_pcap(tmp_path / "empty.pcap", []), [])
    assert result["packet_count"] == 0
    assert set(scores(result)) == {
        "total_score",
        "broadcast_ratio",
        "local_broadcast_ratio",
        "remote_station_ratio",
        "whois_ratio",
        "prop_acked_ratio",
        "props_acked_ratio",
    }
    assert set(scores(result).values()) == {0}


def test_custom_ports_forwarding_and_routed_destinations(tmp_path):
    # DNET=123, DLEN=1, DADR=5, hop count=255; forwarded origin differs from BBMD.
    frame = bacnet_frame(
        port=47809,
        function=4,
        origin=socket.inet_aton("10.0.0.42") + struct.pack("!H", 47809),
        npdu=b"\x01\x20\x00\x7b\x01\x05\xff",
    )
    path = write_pcap(tmp_path / "forwarded.pcap", [frame])
    assert process_pcap(path, [])["packet_count"] == 0
    result = process_pcap(path, [], [47809])
    assert result["packet_count"] == 1
    assert result["dest_type_counter"] == {"RemoteStation": 1}
    assert next(iter(result["traffic_counter"]))[0] == "10.0.0.42"


def test_iam_discovery(tmp_path):
    # Device 123, max APDU 1476, no segmentation, vendor 15.
    frame = bacnet_frame(b"\x10\x00\xc4\x02\x00\x00\x7b\x22\x05\xc4\x91\x03\x21\x0f")
    result = process_pcap(write_pcap(tmp_path / "iam.pcap", [frame]), [])
    assert result["address_map"] == {"10.0.0.1": 123}
    assert result["traffic_type_counter"] == {"IAmRequest": 1}


def test_global_whois_destination_alone_does_not_trigger_extra_penalty(tmp_path):
    # Global DNET with no DADR, followed by hop count.
    frame = bacnet_frame(npdu=b"\x01\x20\xff\xff\x00\xff")
    result = process_pcap(write_pcap(tmp_path / "global.pcap", [frame]), [])
    assert result["dest_type_counter"] == {"GlobalBroadcast": 1}
    assert sum(result["global_whois"].values()) == 0
    assert scores(result)["total_score"] == 70


def test_ip_broadcast_override(tmp_path):
    frame = bacnet_frame(function=10)
    result = process_pcap(
        write_pcap(tmp_path / "broadcast.pcap", [frame]), ["10.0.0.255"]
    )
    assert result["dest_type_counter"] == {"LocalBroadcast": 1}


def test_bad_header_fails_instead_of_publishing_zero(tmp_path):
    path = tmp_path / "invalid.pcap"
    path.write_bytes(b"bad capture")
    with pytest.raises((ValueError, OSError)):
        process_pcap(str(path), [])


def test_truncated_frame_preserves_valid_results(tmp_path):
    path = tmp_path / "partial.pcap"
    write_pcap(path, [bacnet_frame()])
    path.write_bytes(
        path.read_bytes() + struct.pack("<IIII", 101, 0, 100, 100) + b"short"
    )
    result = process_pcap(str(path), [])
    assert result["packet_count"] == 1
    assert result["skipped_frame_count"] == 1


def test_segmented_read_property_ack_keeps_native_fragment_name(tmp_path):
    frame = bacnet_frame(
        b"\x38\x01\x00\x01\x0c\x00", function=10, destination="10.0.0.2"
    )
    result = process_pcap(write_pcap(tmp_path / "segmented.pcap", [frame]), [])
    assert result["traffic_type_counter"] == {"read_property_response_fragment": 1}
    assert result["packet_count"] == 1


@pytest.mark.parametrize("npdu", [b"\x01\x00", b"\x01\x20\xff\xff\x00\xff"])
@pytest.mark.parametrize(
    "parameters, expected",
    [
        (b"\x09\x00\x1b\x3f\xff\xff", 1),  # explicit full instance range
        (b"", 0),  # absent bounds retain the original scoring behavior
        (b"\x09\x0a\x19\x14", 0),  # limited range 10–20
        (b"\x09\x00", 0),  # malformed: missing upper bound
    ],
)
def test_whois_penalty_uses_decoded_bounds_independently_of_destination(
    tmp_path,
    npdu,
    parameters,
    expected,
):
    frame = bacnet_frame(b"\x10\x08" + parameters, npdu=npdu)
    result = process_pcap(write_pcap(tmp_path / "whois-range.pcap", [frame]), [])
    assert sum(result["global_whois"].values()) == expected
    assert scores(result)["total_score"] == (40 if expected else 70)


@pytest.mark.parametrize(
    "service, name, ratio",
    [
        (12, "ReadProperty", "prop_acked_ratio"),
        (14, "ReadPropertyMultiple", "props_acked_ratio"),
    ],
)
@pytest.mark.parametrize("complete_ack", [False, True])
def test_fragments_do_not_inflate_complete_ack_ratios(
    tmp_path, service, name, ratio, complete_ack
):
    frames = [bacnet_frame(b"\x00\x05\x01" + bytes([service]))]
    if complete_ack:
        frames.append(bacnet_frame(b"\x30\x01" + bytes([service])))
    # First and final fragments are both incomplete, in both directions.
    for header in (
        b"\x0c\x05\x01\x00\x01",
        b"\x08\x05\x01\x01\x01",
        b"\x3c\x01\x00\x01",
        b"\x38\x01\x01\x01",
    ):
        frames.append(bacnet_frame(header + bytes([service])))
    result = process_pcap(write_pcap(tmp_path / "fragments.pcap", frames), [])
    types = result["traffic_type_counter"]
    native = "read_property_multiple" if service == 14 else "read_property"
    assert types[name + "Request"] == 1
    assert types.get(name + "ACK", 0) == int(complete_ack)
    assert types[native + "_request_fragment"] == 2
    assert types[native + "_response_fragment"] == 2
    assert "apdu_3" not in types
    assert all(count >= 0 for count in types.values())
    assert sum(types.values()) == result["packet_count"] == len(frames)
    assert scores(result)[ratio] == int(complete_ack)


@pytest.mark.parametrize(
    "apdu, expected",
    [
        (b"\x10\x04", "unconfirmed_private_transfer"),
        (b"\x10\x0b", "unconfirmed_cov_notification_multiple"),
        (b"\x10\x0c", "unconfirmed_audit_notification"),
        (b"\x10\x0d", "who_am_i"),
        (b"\x10\xff", "unknown_unconfirmed_255"),
        (b"\x00\x05\x01\xff", "unknown_confirmed_255_request"),
        (b"\x00\x05\x01\x06", "atomic_read_file_request"),
        (b"\x20\x01\x0f", "WritePropertyACK"),
    ],
)
def test_service_registry_names_are_preserved(tmp_path, apdu, expected):
    result = process_pcap(
        write_pcap(tmp_path / "service.pcap", [bacnet_frame(apdu)]), []
    )
    assert result["traffic_type_counter"] == {expected: 1}
    assert result["packet_count"] == 1
