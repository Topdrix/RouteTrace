import json
import unittest
from unittest.mock import patch
from urllib.error import URLError

from geo_location import add_hop_locations, lookup_ip_location


class FakeResponse:
    def __init__(self, data):
        self.data = json.dumps(data).encode("utf-8")

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def read(self):
        return self.data


class GeoLocationTests(unittest.TestCase):
    @patch("geo_location.urlopen")
    def test_documentation_address_is_not_sent_to_provider(self, urlopen):
        urlopen.return_value = FakeResponse({
            "success": True,
            "city": "Lod",
            "region": "Center District",
            "country": "Israel",
        })

        location = lookup_ip_location("203.0.113.8")

        self.assertEqual(location, "Private / non-public")
        urlopen.assert_not_called()

    @patch("geo_location.urlopen")
    def test_global_ip_location_is_formatted(self, urlopen):
        urlopen.return_value = FakeResponse({
            "success": True,
            "city": "San Jose",
            "region": "California",
            "country": "United States",
        })

        location = lookup_ip_location("8.8.8.8")

        self.assertEqual(location, "San Jose, California, United States")
        urlopen.assert_called_once()
        args, options = urlopen.call_args
        request = args[0]
        self.assertEqual(request.full_url, "https://ipwho.is/8.8.8.8")
        self.assertEqual(options["timeout"], 3)

    @patch("geo_location.urlopen")
    def test_private_hop_is_not_sent_to_provider(self, urlopen):
        location = lookup_ip_location("192.168.1.1")

        self.assertEqual(location, "Private / non-public")
        urlopen.assert_not_called()

    @patch("geo_location.urlopen", side_effect=URLError("offline"))
    def test_provider_failure_is_reported_as_unavailable(self, _urlopen):
        with self.assertLogs("geo_location", level="WARNING"):
            location = lookup_ip_location("8.8.8.8")

        self.assertEqual(location, "Location lookup unavailable")

    @patch("geo_location.lookup_ip_location", return_value="Example City, Exampleland")
    def test_duplicate_hops_are_looked_up_once(self, lookup):
        hops = [
            {"hop": 1, "ip": "8.8.8.8", "time": "1ms"},
            {"hop": 2, "ip": "8.8.8.8", "time": "2ms"},
        ]

        results = add_hop_locations(hops)

        self.assertEqual([hop["location"] for hop in results], [
            "Example City, Exampleland",
            "Example City, Exampleland",
        ])
        lookup.assert_called_once_with("8.8.8.8")

    @patch("geo_location.lookup_ip_location")
    def test_private_hop_uses_nearest_public_location_as_estimate(self, lookup):
        lookup.side_effect = {
            "8.8.8.8": "San Jose, California, United States",
            "10.0.0.1": "Private / non-public",
            "1.1.1.1": "Sydney, New South Wales, Australia",
        }.__getitem__
        hops = [
            {"hop": 1, "ip": "8.8.8.8", "time": "1ms"},
            {"hop": 2, "ip": "10.0.0.1", "time": "2ms"},
            {"hop": 3, "ip": "1.1.1.1", "time": "3ms"},
        ]

        results = add_hop_locations(hops)

        self.assertEqual(
            results[1]["location"],
            "Approx. near Sydney, New South Wales, Australia",
        )

    @patch("geo_location.lookup_ip_location", return_value="Private / non-public")
    def test_private_hop_without_public_location_remains_unlocated(self, _lookup):
        results = add_hop_locations([
            {"hop": 1, "ip": "10.0.0.1", "time": "1ms"},
        ])

        self.assertEqual(results[0]["location"], "Private / non-public")


if __name__ == "__main__":
    unittest.main()
