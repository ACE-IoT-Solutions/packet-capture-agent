import socket
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "PacketCapture"))


def bacnet_frame(
    apdu=b"\x10\x08",
    *,
    port=47808,
    function=11,
    npdu=b"\x01\x00",
    destination="10.0.0.255",
    origin=b"",
):
    body = origin + npdu + apdu
    bvll = struct.pack("!BBH", 0x81, function, len(body) + 4) + body
    udp = struct.pack("!HHHH", port, port, len(bvll) + 8, 0) + bvll
    ip = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        len(udp) + 20,
        0,
        0,
        64,
        17,
        0,
        socket.inet_aton("10.0.0.1"),
        socket.inet_aton(destination),
    )
    return bytes.fromhex("ffffffffffff0011223344550800") + ip + udp


def write_pcap(path, frames):
    data = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for frame in frames:
        data += struct.pack("<IIII", 100, 0, len(frame), len(frame)) + frame
    path.write_bytes(data)
    return str(path)


def write_pcapng(path, frames):
    def block(kind, payload):
        return (
            struct.pack("<II", kind, len(payload) + 12)
            + payload
            + struct.pack("<I", len(payload) + 12)
        )

    data = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    data += block(1, struct.pack("<HHI", 1, 0, 65535))
    for frame in frames:
        payload = struct.pack("<IIIII", 0, 0, 100000000, len(frame), len(frame))
        data += block(6, payload + frame + b"\0" * (-len(frame) % 4))
    path.write_bytes(data)
    return str(path)
