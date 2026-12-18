"""Rust-backed PCAP/PCAPNG analysis with the agent's BACnet metric names.

Destination classification and segmented-ACK naming cross the Python observation callback. Packet
reading, protocol decoding, source counts, edges and discovery run in Rust.
"""

import logging
from collections import Counter
from typing import Any, Dict, List, Tuple

import netifaces as ni
from ot_pcap_processor import Analyzer

_log = logging.getLogger(__name__)

# Keep existing dashboard and VOLTTRON topic names for common services.
_MESSAGE_NAMES = {
    "i_am": "IAmRequest",
    "i_have": "IHaveRequest",
    "who_is": "WhoIsRequest",
    "who_has": "WhoHasRequest",
    "unconfirmed_cov_notification": "UnconfirmedCOVNotificationRequest",
}
for _service, _name in (
    ("read_property", "ReadProperty"),
    ("read_property_multiple", "ReadPropertyMultiple"),
    ("write_property", "WriteProperty"),
    ("write_property_multiple", "WritePropertyMultiple"),
    ("confirmed_cov_notification", "ConfirmedCOVNotification"),
):
    _MESSAGE_NAMES[_service + "_request"] = _name + "Request"
    _MESSAGE_NAMES[_service + "_response"] = _name + "ACK"


def _message_name(name):
    if name in _MESSAGE_NAMES:
        return _MESSAGE_NAMES[name]
    if name.endswith("_error"):
        return "Error"
    if name.startswith("network_NetworkMessageType::"):
        return "".join(part.title() for part in name.split("::", 1)[1].split("_"))
    if name.startswith("Reject "):
        return "RejectPDU"
    if name.startswith("Abort "):
        return "AbortPDU"
    if name in ("apdu_2", "apdu_4"):
        return {"apdu_2": "SimpleAckPDU", "apdu_4": "SegmentAckPDU"}[name]
    if name.startswith("unconfirmed_"):
        return "UnconfirmedRequestPDU"
    return name


def process_pcap(
    pcap_path: str, broadcast_addrs: List[str], bacnet_ports=None
) -> Dict[str, Any]:
    """Read a capture with the native analyzer, without retaining packet objects.

    The legacy global-Who-Is penalty counts explicit instance range 0–4194303,
    independently of destination addressing, using the native decoded bounds.
    Malformed frames are counted separately rather than logged with packet data.
    """
    broadcasts = set(broadcast_addrs)
    destinations = Counter()
    global_whois = Counter()
    segmented_acks = Counter()

    def observe(event):
        if event["kind"] != "bacnet_ip":
            return
        observation = event["observation"]
        destination = observation["destination"]
        kind = destination["kind"]
        if kind == "station":
            if destination["network"] is not None:
                name = "RemoteStation"
            else:
                mac = destination["mac"]
                ip = ".".join(map(str, mac[:4])) if len(mac) == 6 else None
                name = "LocalBroadcast" if ip in broadcasts else "LocalStation"
        else:
            name = {
                "local_broadcast": "LocalBroadcast",
                "remote_broadcast": "RemoteBroadcast",
                "global_broadcast": "GlobalBroadcast",
            }[kind]
        destinations[name] += 1
        service = observation["service"]
        if (
            observation["message_kind"]["kind"] == "complex_ack"
            and observation["segmentation"]["segmented"]
            and service
        ):
            native = "apdu_3"
            mapped = _MESSAGE_NAMES.get(service["name"] + "_response")
            if mapped:
                segmented_acks[(native, mapped)] += 1
        if observation["who_is_range"] == {
            "kind": "bounded",
            "low_limit": 0,
            "high_limit": 4194303,
        }:
            # The key is used only to sum counts for the score.
            global_whois[observation["outer_source"]] += 1

    analyzer = Analyzer(bacnet_ports=bacnet_ports, modbus_ports=[])
    analyzer.read_capture(pcap_path, on_observation=observe)
    summary = analyzer.summary()
    messages = Counter()
    broadcast_src = Counter()
    for source in summary["sources"]:
        if source["protocol"] != "bacnet":
            continue
        for name, count in source["messages"].items():
            messages[_message_name(name)] += count
        if source["broadcasts"]:
            broadcast_src[source["address"]] += source["broadcasts"]
    for (native, mapped), count in segmented_acks.items():
        messages[native] -= count
        if messages[native] == 0:
            del messages[native]
        messages[mapped] += count
    address_map = {
        device["address"]: device["instance"] for device in summary["devices"]
    }
    if summary["skipped_frames"] or summary["capture_stopped_early"]:
        _log.warning(
            "Capture analysis skipped %s frames; stopped early: %s; reasons: %s",
            summary["skipped_frames"],
            summary["capture_stopped_early"],
            summary["skip_reasons"],
        )
    return {
        "traffic_counter": {
            (edge["source"], edge["destination"]): edge["count"]
            for edge in summary["edges"]
            if edge["protocol"] == "bacnet"
        },
        "traffic_type_counter": messages,
        "dest_type_counter": destinations,
        "broadcast_src": broadcast_src,
        "global_whois": global_whois,
        "address_map": address_map,
        "reverse_address_map": {
            device: address for address, device in address_map.items()
        },
        "packet_count": sum(messages.values()),
        "malformed_packet_count": summary["malformed_packets"],
        "skipped_frame_count": summary["skipped_frames"],
        "capture_stopped_early": summary["capture_stopped_early"],
    }


def generate_scores(
    traffic_counter: Dict[Tuple[str, str], int],
    traffic_type_counter: Dict[str, int],
    dest_type_counter: Dict[str, int],
    global_whois: Dict[str, int],
) -> Dict[str, float]:
    """Takes a set of counters and scores the observed traffic based on BACnet best practices.

    This function evaluates BACnet network health by analyzing traffic patterns and calculating
    a score based on key metrics. Lower scores indicate potential issues with the network.

    Args:
        traffic_counter: Counter mapping source-destination pairs to packet counts
        traffic_type_counter: Counter mapping message types to packet counts
        dest_type_counter: Counter mapping destination types to packet counts
        global_whois: Counter mapping sources to global Who-Is request counts

    Returns:
        A dictionary containing the network score and component ratios:
        - total_score: Overall network health score (0-100)
        - local_broadcast_ratio: Ratio of local broadcast traffic
        - remote_station_ratio: Ratio of unicast (point-to-point) traffic
        - whois_ratio: Ratio of Who-Is/Who-Has discovery traffic
        - prop_acked_ratio: Read Property response success rate
        - props_acked_ratio: Read Property Multiple response success rate
    """
    # Start with a perfect score of 100
    score = 100.0

    # Calculate total traffic volume
    total_traffic = sum(traffic_counter.values())
    if total_traffic == 0:
        return {
            "total_score": 0.0,
            "broadcast_ratio": 0.0,
            "local_broadcast_ratio": 0.0,
            "remote_station_ratio": 0.0,
            "whois_ratio": 0.0,
            "prop_acked_ratio": 0.0,
            "props_acked_ratio": 0.0,
        }

    # Calculate ratios of different address types
    global_broadcast_ratio = dest_type_counter.get("GlobalBroadcast", 0) / total_traffic
    local_broadcast_ratio = dest_type_counter.get("LocalBroadcast", 0) / total_traffic
    remote_station_ratio = dest_type_counter.get("RemoteStation", 0) / total_traffic

    # Calculate ratios for specific message types
    whois_ratio = (
        traffic_type_counter.get("WhoIsRequest", 0)
        + traffic_type_counter.get("WhoHasRequest", 0)
    ) / total_traffic

    # Calculate ratio of global Who-Is requests
    global_whois_ratio = (
        sum(global_whois.values()) / total_traffic if global_whois else 0
    )

    # Calculate response success rates for Read Property requests
    # Use 1 as default to avoid division by zero
    prop_requests = traffic_type_counter.get("ReadPropertyRequest", 0)
    prop_acks = traffic_type_counter.get("ReadPropertyACK", 0)
    prop_acked_ratio = prop_acks / prop_requests if prop_requests > 0 else 1.0

    # Calculate response success rates for Read Property Multiple requests
    props_requests = traffic_type_counter.get("ReadPropertyMultipleRequest", 0)
    props_acks = traffic_type_counter.get("ReadPropertyMultipleACK", 0)
    props_acked_ratio = props_acks / props_requests if props_requests > 0 else 1.0

    # Calculate average traffic per device pair
    device_traffic = total_traffic / len(traffic_counter) if traffic_counter else 0

    # Calculate total broadcast ratio (both global and local)
    broadcast_ratio = global_broadcast_ratio + local_broadcast_ratio

    # Apply scoring penalties based on network best practices

    # Penalize excessive broadcast traffic (should be below 1%)
    if broadcast_ratio > 0.01:
        score -= 5 + (10 * broadcast_ratio)

    # Penalize excessive discovery traffic (Who-Is/Who-Has should be below 1%)
    if whois_ratio > 0.01:
        score -= 5 + (10 * whois_ratio)

    # Heavily penalize global Who-Is requests (especially harmful)
    if global_whois_ratio > 0.01:
        score -= 10 + (20 * global_whois_ratio)

    # Penalize very chatty devices
    if device_traffic > 100:
        score -= 5 + (device_traffic / 100)

    # Penalize poor Read Property response rates (should be above 98%)
    if prop_acked_ratio < 0.98:
        score -= 5 + (100 * (1 - prop_acked_ratio))

    # Penalize poor Read Property Multiple response rates (should be above 97%)
    if props_acked_ratio < 0.97:
        score -= 5 + (100 * (1 - props_acked_ratio))

    # Ensure score doesn't go below 0
    score = max(0, score)

    # Return the final score and component ratios
    return {
        "total_score": score,
        "broadcast_ratio": broadcast_ratio,
        "local_broadcast_ratio": local_broadcast_ratio,
        "remote_station_ratio": remote_station_ratio,
        "whois_ratio": whois_ratio,
        "prop_acked_ratio": prop_acked_ratio,
        "props_acked_ratio": props_acked_ratio,
    }


def rank_broadcast(broadcast_src: Dict[str, int]) -> List[Tuple[str, int]]:
    """Sort broadcast sources by number of packets to identify top broadcast generators.

    Args:
        broadcast_src: Dictionary mapping source addresses to broadcast packet counts

    Returns:
        List of (source, count) tuples sorted in descending order by count
    """
    return sorted(broadcast_src.items(), key=lambda x: x[1], reverse=True)


def get_local_broadcast() -> List[str]:
    """Walks local network interfaces and collects all broadcast addresses.

    This function scans all network interfaces on the local machine and extracts
    the broadcast addresses for each interface with an IPv4 address assignment.

    Returns:
        List of broadcast address strings (e.g., ['192.168.1.255', '10.0.0.255'])
    """
    broadcast_addrs: List[str] = []

    # Iterate through all network interfaces
    for interface in ni.interfaces():
        # Get address information for each interface
        try:
            for index, addresses in ni.ifaddresses(interface).items():
                for address in addresses:
                    # Only consider addresses with both broadcast and netmask attributes (IPv4)
                    if "broadcast" in address and "netmask" in address:
                        broadcast_addrs.append(address["broadcast"])
        except Exception:
            # Skip interfaces that can't be processed
            continue

    return broadcast_addrs
