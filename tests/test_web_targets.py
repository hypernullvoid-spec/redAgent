"""Tests for web-endpoint derivation and recon flow target selection.

Covers the fix where web scanners were fed the bare CIDR (probing only :80/:443)
instead of the http(s)://host:port URLs discovery actually found.
"""

from dataclasses import dataclass

from safeguard.recon.assets import AssetInventory
from safeguard.recon.flow import ReconFlow
from safeguard.recon.web import web_endpoints
from safeguard.tools.schema import Asset, AssetType, ToolResult, ToolStatus


def _inv(*assets):
    inv = AssetInventory()
    inv.add_all(assets)
    return inv


# -- web_endpoints -----------------------------------------------------------
def test_service_on_nonstandard_port_becomes_http_url():
    inv = _inv(Asset(address="172.18.0.2", asset_type=AssetType.SERVICE,
                     port=3000, service="ppp"))  # nmap mislabels; port wins
    assert web_endpoints(inv) == ["http://172.18.0.2:3000"]


def test_tls_port_becomes_https_and_standard_ports_drop_port():
    inv = _inv(
        Asset(address="h", asset_type=AssetType.SERVICE, port=443, service="https"),
        Asset(address="h", asset_type=AssetType.SERVICE, port=80, service="http"),
    )
    assert set(web_endpoints(inv)) == {"https://h", "http://h"}


def test_confirmed_endpoint_url_is_authoritative():
    inv = _inv(Asset(address="172.18.0.2", asset_type=AssetType.ENDPOINT,
                     port=3000, protocol="http",
                     tech={"url": "http://172.18.0.2:3000/"}))
    assert web_endpoints(inv) == ["http://172.18.0.2:3000"]


def test_non_web_service_ignored_and_empty_inventory():
    inv = _inv(Asset(address="h", asset_type=AssetType.SERVICE, port=22,
                     service="ssh"))
    assert web_endpoints(inv) == []
    assert web_endpoints(AssetInventory()) == []


# -- recon flow target selection --------------------------------------------
@dataclass
class _Adapter:
    name: str


@dataclass
class _Outcome:
    result: object
    allowed: bool = True
    denial: object = None


class _RecordingPipeline:
    """Records the target of every execute() and returns canned assets for nmap."""

    def __init__(self):
        self.seen: list[tuple[str, str]] = []  # (tool, target)

    def execute(self, adapter, req):
        tool = adapter.name
        target = req.invocation.target
        self.seen.append((tool, target))
        assets = []
        if tool == "nmap":
            assets = [Asset(address="172.18.0.2", asset_type=AssetType.SERVICE,
                            port=3000, service="ppp")]
        return _Outcome(ToolResult(tool=tool, status=ToolStatus.OK,
                                   target=target, assets=assets))


class _Registry:
    def adapter(self, tool):
        return _Adapter(name=tool)


def test_recon_flow_feeds_web_tools_the_discovered_url():
    pipe = _RecordingPipeline()
    flow = ReconFlow(pipe, _Registry())
    flow.run(["172.18.0.2/32"], plan=["nmap", "httpx"])
    # nmap gets the raw CIDR; httpx gets the derived URL from nmap's discovery.
    assert ("nmap", "172.18.0.2/32") in pipe.seen
    assert ("httpx", "http://172.18.0.2:3000") in pipe.seen
    assert ("httpx", "172.18.0.2/32") not in pipe.seen
