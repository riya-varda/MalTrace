"""VirusTotal API client for hash-only reputation lookups."""

import requests
import vt


class VirusTotalClient:
    """Thin wrapper around vt-py for hash-only lookups."""

    def __init__(self, api_key: str) -> None:
        self.api_key = api_key
        self.client = vt.Client(api_key)

    def check_connectivity(self) -> bool:
        """Check if the VirusTotal API endpoint is reachable."""
        try:
            response = requests.get(
                "https://www.virustotal.com/api/v3/ip_addresses/1.1.1.1",
                headers={"x-apikey": self.api_key},
                timeout=10,
            )
            return response.status_code == 200
        except Exception:
            return False

    def check_api_key(self) -> bool:
        """Verify whether the configured VirusTotal API key is valid."""
        try:
            me = self.client.get_object("/me")
            return me is not None
        except Exception:
            return False

    def close(self) -> None:
        """Close the underlying VirusTotal HTTP client."""
        if getattr(self, "client", None) is not None:
            self.client.close()
