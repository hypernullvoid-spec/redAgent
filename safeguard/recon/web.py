"""Derive web endpoint URLs from a discovered asset inventory.

Recon discovers services (nmap: host+port) and endpoints (httpx: confirmed
URLs). Web scanners (nuclei, nikto, whatweb) need an ``http(s)://host:port`` URL,
not a bare host or CIDR — feeding them the raw ROE target is why a service on a
non-standard port (e.g. 3000) is never scanned. :func:`web_endpoints` turns the
inventory into the concrete URLs the web tools should hit.

Precedence:
* an ``endpoint`` asset with a confirmed URL (from httpx) is authoritative;
* otherwise a ``service`` asset that looks like HTTP becomes ``scheme://host:port``
  (scheme inferred from the port / service name).
"""

from __future__ import annotations

from safeguard.recon.assets import AssetInventory

# Ports commonly serving HTTP(S). TLS ports get https; everything else http.
_TLS_PORTS = {443, 8443, 9443, 4443}
_WEB_PORTS = {80, 81, 443, 591, 3000, 5000, 8000, 8008, 8080, 8081, 8443,
              8888, 9000, 9200, 9443}
_WEB_SERVICES = {"http", "https", "http-proxy", "http-alt", "https-alt",
                 "ssl/http", "http-mgmt", "webcache"}


def _scheme_for(port: int | None, service: str | None) -> str:
    if service and "https" in service:
        return "https"
    if port in _TLS_PORTS:
        return "https"
    return "http"


def _looks_web(port: int | None, service: str | None) -> bool:
    if service and any(s in service for s in ("http", "https", "ssl/http")):
        return True
    return port in _WEB_PORTS


def web_endpoints(inventory: AssetInventory) -> list[str]:
    """Return de-duplicated ``http(s)://host[:port]`` URLs to scan."""
    urls: set[str] = set()

    # 1. Confirmed endpoints (httpx already resolved scheme + url).
    for a in inventory.by_type("endpoint"):
        url = (a.tech or {}).get("url")
        if url:
            urls.add(url.rstrip("/"))
        elif a.port:
            scheme = _scheme_for(a.port, a.service)
            urls.add(f"{scheme}://{a.address}:{a.port}")

    # 2. Services that look like HTTP but were not confirmed as an endpoint.
    for a in inventory.by_type("service"):
        if not _looks_web(a.port, a.service):
            continue
        scheme = _scheme_for(a.port, a.service)
        host = a.address
        if a.port in (80, 443):
            urls.add(f"{scheme}://{host}")
        elif a.port:
            urls.add(f"{scheme}://{host}:{a.port}")

    return sorted(urls)
