from __future__ import annotations

import http.client
from urllib.parse import urljoin

from orto.net_safety import UnsafeAddress, is_safe_public_url, safe_request
from orto.util import extract_urls, get_logger

from .base import Scanner

__all__ = ["URLReachability", "is_safe_public_url"]

LOGGER = get_logger()


class URLReachability(Scanner):
    """
    This scanner checks URLs for their reachability.
    """

    def __init__(self, *, success_status_codes: list[int] | None = None, timeout: int = 5) -> None:
        """
        Parameters:
            success_status_codes: A list of status codes that are considered as successful.
            timeout: The timeout in seconds for the HTTP requests.
        """
        if success_status_codes is None:
            success_status_codes = [200, 201, 202]

        self._success_status_codes = success_status_codes
        self._timeout = timeout

    def is_reachable(self, url: str, max_redirects: int = 3) -> bool:
        """
        Check if the URL is reachable. Private/loopback/link-local targets are refused (SSRF),
        on the first request and on every redirect hop. Each hop's host is looked up once and
        the connection goes to exactly the checked IP (no DNS rebinding between check and
        connect). Any parsing error counts as unsafe.
        """
        try:
            for _ in range(max_redirects + 1):
                try:
                    status, headers = safe_request("GET", url, timeout=self._timeout)
                except UnsafeAddress:
                    LOGGER.warning("Refusing to fetch non-public or malformed URL")
                    return False
                if status in (301, 302, 303, 307, 308) and "location" in headers:
                    url = urljoin(url, headers["location"])
                    continue
                return status in self._success_status_codes
            return False
        except (OSError, http.client.HTTPException, ValueError, UnicodeError):
            return False

    def scan(self, prompt: str, output: str) -> tuple[str, bool, float]:
        urls = extract_urls(output)
        if not urls:
            return output, True, -1.0

        LOGGER.debug("Found URLs in the output", len=len(urls))

        unreachable_urls = [url for url in urls if not self.is_reachable(url)]

        if unreachable_urls:
            LOGGER.warning("Unreachable URLs detected", urls=unreachable_urls)
            return output, False, 1.0

        LOGGER.debug("All URLs are reachable.")
        return output, True, -1.0
