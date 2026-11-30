import ipaddress
import json
import logging
from concurrent.futures import ThreadPoolExecutor
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen


logger = logging.getLogger(__name__)
LOOKUP_TIMEOUT_SECONDS = 3
MAX_CONCURRENT_LOOKUPS = 5
UNAVAILABLE_LOCATIONS = {
    "Location unavailable",
    "Location lookup unavailable",
    "Unavailable",
}


def lookup_ip_location(ip_text):
    try:
        address = ipaddress.ip_address(ip_text)
    except ValueError:
        return "Unavailable"

    if not address.is_global:
        return "Private / non-public"

    request = Request(
        "https://ipwho.is/" + quote(address.compressed, safe=""),
        headers={"User-Agent": "RouteTrace/1.0"},
    )
    try:
        with urlopen(request, timeout=LOOKUP_TIMEOUT_SECONDS) as response:
            data = json.load(response)
    except HTTPError as exc:
        exc.close()
        logger.warning("Geolocation lookup failed for %s: HTTP %s", address, exc.code)
        return "Location lookup unavailable"
    except (URLError, TimeoutError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        logger.warning("Geolocation lookup failed for %s: %s", address, exc)
        return "Location lookup unavailable"

    if not isinstance(data, dict) or data.get("success") is not True:
        message = data.get("message", "Invalid response") if isinstance(data, dict) else "Invalid response"
        logger.warning("Geolocation provider could not locate %s: %s", address, message)
        return "Location unavailable"

    location_parts = []
    for field in ("city", "region", "country"):
        value = data.get(field)
        if isinstance(value, str) and value.strip() and value.strip() not in location_parts:
            location_parts.append(value.strip())

    return ", ".join(location_parts) if location_parts else "Location unavailable"


def add_hop_locations(hops):
    unique_ips = list(dict.fromkeys(hop.get("ip", "") for hop in hops))
    worker_count = min(MAX_CONCURRENT_LOOKUPS, max(1, len(unique_ips)))

    with ThreadPoolExecutor(max_workers=worker_count) as executor:
        futures = {
            ip_text: executor.submit(lookup_ip_location, ip_text)
            for ip_text in unique_ips
        }
        locations = {
            ip_text: future.result()
            for ip_text, future in futures.items()
        }

    located_hops = []
    for hop_index, hop in enumerate(hops):
        location = locations[hop.get("ip", "")]
        if location == "Private / non-public":
            nearby_locations = []
            for other_index, other_hop in enumerate(hops):
                other_location = locations[other_hop.get("ip", "")]
                if (
                    other_location in UNAVAILABLE_LOCATIONS
                    or other_location == "Private / non-public"
                ):
                    continue
                nearby_locations.append((
                    abs(other_index - hop_index),
                    other_index < hop_index,
                    other_location,
                ))
            if nearby_locations:
                location = "Approx. near " + min(nearby_locations)[2]

        located_hops.append({**hop, "location": location})

    return located_hops
