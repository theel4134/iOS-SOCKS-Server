#!python3
# Socks5/HTTP Proxy server for Pythonista by @nneonneo
# Pretty statistics view and IPv6 support added by @philrosenthal

import ipaddress
import logging
import socket
import threading

from lib.socks5_server import AsyncSocks5Handler
from lib.http_proxy_server import AsyncHTTPProxyHandler
from lib.proxy_server import AsyncProxyServer
from lib.status import StatusMonitor

logging.basicConfig(level=logging.ERROR)

# --------------------------------------------------------------------------
# SK Telecom (SKT) field notes
#   * Cellular APN ("lte.sktelecom.com") is dual-stack: device receives a
#     CGNAT IPv4 (typically 10.x or 100.64/10) plus a global IPv6 from
#     2001:2D8::/32. Both pdp_ip0 addresses are picked up automatically below.
#   * Port 25 (SMTP) and 80 inbound are blocked on cellular by SKT policy —
#     this proxy is for outbound traffic only and is unaffected.
#   * Carrier-grade NAT mappings are torn down after ~5–10 min of idle. The
#     TCP keepalive applied in lib/proxy_server.py keeps long-lived sessions
#     (SSH, WebSocket, IRC) from being silently dropped.
#   * iSH does not expose IPv6 to its userland yet, so when running inside
#     iSH on an SKT line the proxy is effectively IPv4-only even though the
#     phone has a working v6 address.
# --------------------------------------------------------------------------

# IP over which the proxy will be available (probably WiFi IP)
PROXY_HOST = "172.20.10.1"
# IP over which the proxy will attempt to connect to the Internet
CONNECT_HOST_IPV4 = "0.0.0.0"
CONNECT_HOST_IPV6 = None
# Time out connections after being idle for this long (in seconds)
IDLE_TIMEOUT = 1800

LISTEN_HOST = "0.0.0.0"
SOCKS_PORT = 9876
HTTP_PORT = 9877
WPAD_PORT = 8088

USE_PHONE_VPN = True
CUSTOM_RESOLVERS = []

# ----- Hotspot fingerprint normalization (intended for use within your own
# tariff). When enabled the proxy:
#   * Sets the outbound IPv4 TTL / IPv6 hop-limit to 64 — matches the value
#     iOS uses for packets it originates itself, so per-packet TTL deltas
#     between proxied and native traffic disappear.
#   * Rewrites the HTTP proxy's User-Agent to a recent Safari/iOS string on
#     plain (non-CONNECT) HTTP requests only. HTTPS is end-to-end encrypted
#     and is never modified.
# Set HOTSPOT_DISGUISE = False to disable both behaviours.
HOTSPOT_DISGUISE = True
HOTSPOT_DISGUISE_TTL = 64
HOTSPOT_DISGUISE_USER_AGENT = (
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) "
    "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Mobile/15E148 Safari/604.1"
)

# Korean-carrier DNS presets. To use one, set CUSTOM_RESOLVERS = KR_DNS_SKT etc.
# Notes:
#   * SKT's APN-issued DNS (10.x range) is not reachable from outside the modem
#     stack, so we list SKT's public-facing recursive resolvers instead.
#   * KT/KISA 168.126.63.1 is the historically lowest-latency resolver inside
#     Korean networks regardless of carrier.
#   * Cloudflare/Google still work fine on SKT but add ~10-30 ms RTT vs. local.
KR_DNS_SKT = [
    "219.250.36.130",   # ns.nuri.net (SKB recursive)
    "210.220.163.82",   # ns2.nuri.net
    "168.126.63.1",     # KT/KISA — universal Korean fallback
    "1.1.1.1",
]
KR_DNS_KT = ["168.126.63.1", "168.126.63.2", "1.1.1.1"]
KR_DNS_LGU = ["164.124.101.2", "203.248.252.2", "1.1.1.1"]

initial_output = ""

# Keep the screen on and request extended background runtime on iOS.
from lib import ios_runtime

ios_runtime.disable_idle_timer()
ios_runtime.begin_background_task()


def is_globally_routable(ipv6_address):
    non_routable_networks = [
        "ff00::/8",  # Multicast address range
        "fe80::/10",  # Link-local address range
        "fc00::/7",  # Unique local address range
        "::/8",  # Unspecified address range
        "2001:db8::/32",  # Documentation address range
        "2001::/32",  # Teredo address range
        "2002::/16",  # 6to4 address range
        "ff02::/16",  # Link-local multicast address range
    ]
    for network in non_routable_networks:
        if ipaddress.ip_address(ipv6_address) in ipaddress.ip_network(network):
            return False
    return True


DEFAULT_RESOLVERS = [
    "1.0.0.1",
    "1.1.1.1",
    "8.8.8.8",
    "2606:4700:4700::1111",
    "2606:4700:4700::1001",
    "2001:4860:4860::8844",
]

try:
    # TODO: configurable DNS (or find a way to use the cell network's own DNS)
    import dns.asyncresolver

    resolver = dns.asyncresolver.Resolver(configure=False)
    resolver.nameservers += CUSTOM_RESOLVERS or DEFAULT_RESOLVERS
except ImportError:
    # pip install dnspython
    print("Warning: dnspython not available; falling back to system DNS")
    resolver = None

try:
    # We want the WiFi address so that clients know what IP to use.
    # We want the non-WiFi (cellular?) address so that we can force network
    #  traffic to go over that network. This allows the proxy to correctly
    #  forward traffic to the cell network even when the WiFi network is
    #  internet-enabled but limited (e.g. firewalled)

    from collections import defaultdict

    from lib import ifaddrs

    ipv4_output = ""
    ipv6_output = ""

    interfaces = ifaddrs.get_interfaces()
    iftypes = defaultdict(list)

    # Apple-internal / peer-to-peer / housekeeping interfaces that should never
    # be selected as either the client-facing or upstream interface.
    # awdl* = AirDrop/AirPlay peer link, llw* = low-latency WLAN companion,
    # anpi* = Apple Network Provisioning, nan* = Wi-Fi Aware, ap* = hotspot AP
    # (the L2 radio side; user traffic flows over bridge*), XHC* = USB host,
    # gif*/stf* = generic/6to4 tunnels.
    IGNORE_PREFIXES = (
        "lo", "awdl", "llw", "anpi", "nan", "ap", "XHC", "gif", "stf",
    )
    # Cellular interface name prefixes seen on iOS (modem-dependent):
    #   pdp_ip*  — classic name still present on most iPhones
    #   rmnet*   — newer Qualcomm modem path used in iOS 17+ on some devices
    #   wwan*    — defensive: future-proofing for other modem stacks
    CELL_PREFIXES = ("pdp_ip", "rmnet", "wwan")
    # VPN-style tunnels. Private Relay also surfaces as utun*; treating it as
    # VPN means USE_PHONE_VPN controls whether we route through it.
    VPN_PREFIXES = ("utun", "ipsec", "ppp")

    # Linux-style interface names presented inside iSH (Alpine on iOS) and
    # generic Linux hosts. iSH tunnels the iOS network into a single eth0;
    # treating it like "en" lets the rest of the logic pick it up as the
    # client-facing interface.
    LAN_PREFIXES = ("en", "eth", "wlan", "wlp", "wlx", "ens", "enp", "eno")

    for iface in interfaces:
        if not iface.addr:
            continue
        # Only keep AF_INET / AF_INET6; AF_LINK / AF_PACKET return raw bytes
        # in .address and would break downstream string handling.
        if iface.addr.family not in (socket.AF_INET, socket.AF_INET6):
            continue
        name = iface.name
        if name.startswith(IGNORE_PREFIXES):
            continue
        if name.startswith(LAN_PREFIXES):
            iftypes["en"].append(iface)
        elif name.startswith("bridge"):
            iftypes["bridge"].append(iface)
        elif name.startswith(VPN_PREFIXES):
            iftypes["vpn"].append(iface)
        elif name.startswith(CELL_PREFIXES):
            iftypes["cell"].append(iface)
        else:
            # Unknown interface — log but do not assume it is cellular.
            iftypes["unknown"].append(iface)

    if iftypes["vpn"] and USE_PHONE_VPN:
        ipv4_output += "VPN use enabled (change with USE_PHONE_VPN)\n"
        new_ifaces = []
        new_ifaces.extend(iftypes["vpn"])
        new_ifaces.extend(iftypes["cell"])
        iftypes["cell"] = new_ifaces

    if iftypes["bridge"]:
        # iOS Personal Hotspot always assigns the gateway 172.20.10.1 inside
        # the /28 subnet 172.20.10.0/28 on the bridge interface. Prefer such
        # an interface over any other bridge (e.g. macOS Internet Sharing's
        # bridge0 which can coexist when running on a Mac).
        IOS_HOTSPOT_NET = ipaddress.ip_network("172.20.10.0/28")

        def _is_ios_hotspot(b):
            try:
                return (
                    b.addr.family == socket.AF_INET
                    and ipaddress.ip_address(b.addr.address) in IOS_HOTSPOT_NET
                )
            except ValueError:
                return False

        iface = next(
            (b for b in iftypes["bridge"] if _is_ios_hotspot(b)),
            None,
        ) or next(
            (b for b in iftypes["bridge"] if b.addr.family == socket.AF_INET),
            None,
        )
        if iface:
            is_ios_hs = _is_ios_hotspot(iface)
            label = "iOS Personal Hotspot" if is_ios_hs else "hotspot/bridge"
            initial_output = (
                "Assuming proxy will be accessed over %s (%s) at %s\n"
                % (label, iface.name, iface.addr.address)
            )
            PROXY_HOST = iface.addr.address
            if is_ios_hs:
                # /28 leaves .2 – .14 (13 usable client slots); .15 = broadcast.
                initial_output += (
                    "  Hotspot subnet: 172.20.10.0/28  •  client range:"
                    " 172.20.10.2 – 172.20.10.14\n"
                )
    elif iftypes["en"]:
        iface = next(
            (iface for iface in iftypes["en"] if iface.addr.family == socket.AF_INET),
            None,
        )
        if iface:
            initial_output += (
                "Assuming proxy will be accessed over WiFi (%s) at %s\n"
                % (iface.name, iface.addr.address)
            )
            PROXY_HOST = iface.addr.address
    else:
        initial_output += (
            "Warning: could not get WiFi address; assuming %s\n" % PROXY_HOST
        )

    if iftypes.get("unknown"):
        unknown_names = sorted({i.name for i in iftypes["unknown"]})
        ipv4_output += (
            "Note: ignoring unrecognized interfaces: %s\n" % ", ".join(unknown_names)
        )

    if iftypes["cell"]:
        iface_ipv4 = next(
            (iface for iface in iftypes["cell"] if iface.addr.family == socket.AF_INET),
            None,
        )
        iface_ipv6 = None

        is_vpn = iface_ipv4 and iface_ipv4.name.startswith(VPN_PREFIXES)

        if iface_ipv4:
            ipv4_output += "Will connect to IPv4 servers over interface %s at %s\n" % (
                iface_ipv4.name,
                iface_ipv4.addr.address,
            )
            CONNECT_HOST_IPV4 = iface_ipv4.addr.address

            # Create a list of all IPv6 addresse that are globally routable and match the IPv4 interface
            iface_ipv6_list = [
                iface
                for iface in iftypes["cell"]
                if iface.addr.family == socket.AF_INET6
                and iface.addr.address
                and (is_globally_routable(iface.addr.address) if not is_vpn else True)
                and iface.name == iface_ipv4.name
            ]

            # Select the last IPv6 address to select the temporary address for reduced tracking
            iface_ipv6 = iface_ipv6_list[-1] if iface_ipv6_list else None

        if iface_ipv6 is None and not is_vpn:
            # Create a list of all IPv6 addresses that are globally routable
            iface_ipv6_list = [
                iface
                for iface in iftypes["cell"]
                if iface.addr.family == socket.AF_INET6
                and iface.addr.address
                and is_globally_routable(iface.addr.address)
            ]

            # Select the last IPv6 address to select the temporary address for reduced tracking
            iface_ipv6 = iface_ipv6_list[-1] if iface_ipv6_list else None

        if iface_ipv6:
            ipv6_output += "Will connect to IPv6 servers over interface %s at %s\n" % (
                iface_ipv6.name,
                iface_ipv6.addr.address,
            )
            # Test IPv6 connectivity
            test_socket = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            try:
                test_socket.settimeout(5)
                test_socket.bind((iface_ipv6.addr.address, 0))
                test_socket.connect(("2606:4700:4700::1111", 80))
                CONNECT_HOST_IPV6 = iface_ipv6.addr.address
            except Exception as e:
                ipv6_output += (
                    "Failed to connect to 2606:4700:4700::1111 over IPv6 due to: %s\n"
                    % str(e)
                )
                CONNECT_HOST_IPV6 = None
            finally:
                test_socket.close()

    initial_output += ipv4_output + ipv6_output
    print(initial_output)
except Exception as e:
    logging.error("Address detection failed: %s: %s", type(e).__name__, e)
    import traceback

    traceback.print_exc()

    interfaces = None


def create_wpad_server(hhost, hport, phost, pport):
    from http.server import BaseHTTPRequestHandler, HTTPServer

    # Most PAC parsers only understand bare IPv4/host names in SOCKS directives;
    # if PROXY_HOST is an IPv6 literal we wrap it in brackets defensively so the
    # generated file at least round-trips through stricter parsers.
    proxy_host_str = "[%s]" % phost if ":" in phost else phost

    pac_body = (
        """
function FindProxyForURL(url, host)
{
   if (isPlainHostName(host)) {
      return "DIRECT";
   }
   if (isInNet(host, "192.168.0.0", "255.255.0.0")) {
      return "DIRECT";
   }
   // Covers 172.16.0.0/12 — including the iOS Personal Hotspot subnet
   // 172.20.10.0/28, so hotspot clients reach each other and the gateway
   // (the iPhone running this proxy) without bouncing through SOCKS.
   if (isInNet(host, "172.16.0.0", "255.240.0.0")) {
      return "DIRECT";
   }
   if (isInNet(host, "10.0.0.0", "255.0.0.0")) {
      return "DIRECT";
   }
   if (isInNet(host, "169.254.0.0", "255.255.0.0")) {
      return "DIRECT";  // link-local
   }
   return "SOCKS5 %s:%d; SOCKS %s:%d; DIRECT";
}
"""
        % (proxy_host_str, pport, proxy_host_str, pport)
    ).lstrip().encode()

    class HTTPHandler(BaseHTTPRequestHandler):
        def do_HEAD(s):
            s.send_response(200)
            s.send_header("Content-type", "application/x-ns-proxy-autoconfig")
            s.send_header("Content-Length", str(len(pac_body)))
            s.end_headers()

        def do_GET(s):
            s.send_response(200)
            s.send_header("Content-type", "application/x-ns-proxy-autoconfig")
            s.send_header("Content-Length", str(len(pac_body)))
            s.end_headers()
            s.wfile.write(pac_body)

        def log_message(s, format, *args):
            # Keep the StatusMonitor screen tidy; WPAD requests are noisy.
            pass

    HTTPServer.allow_reuse_address = True
    server = HTTPServer((hhost, hport), HTTPHandler)
    return server


def run_wpad_server(server):
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    import asyncio

    wpad_server = create_wpad_server(LISTEN_HOST, WPAD_PORT, PROXY_HOST, SOCKS_PORT)

    initial_output += "PAC URL: http://{}:{}/wpad.dat\n".format(PROXY_HOST, WPAD_PORT)
    initial_output += "SOCKS Address: {}:{}\n".format(
        PROXY_HOST or LISTEN_HOST, SOCKS_PORT
    )
    initial_output += "HTTP Proxy Address: {}:{}\n".format(
        PROXY_HOST or LISTEN_HOST, HTTP_PORT
    )
    stats = StatusMonitor(initial_output)
    logging.getLogger().addHandler(stats)

    thread = threading.Thread(target=run_wpad_server, args=(wpad_server,))
    thread.daemon = True
    thread.start()

    async def main():
        server = AsyncProxyServer(
            AsyncSocks5Handler,
            listen_hosts=LISTEN_HOST,
            listen_port=SOCKS_PORT,
            traffic_stats=stats,
            resolver=resolver,
            connect_host_ipv4=CONNECT_HOST_IPV4,
            connect_host_ipv6=CONNECT_HOST_IPV6,
            force_ttl=HOTSPOT_DISGUISE_TTL if HOTSPOT_DISGUISE else None,
            rewrite_user_agent=(
                HOTSPOT_DISGUISE_USER_AGENT if HOTSPOT_DISGUISE else None
            ),
        )
        asyncio.create_task(server.run())

        server = AsyncProxyServer(
            AsyncHTTPProxyHandler,
            listen_hosts=LISTEN_HOST,
            listen_port=HTTP_PORT,
            traffic_stats=stats,
            resolver=resolver,
            connect_host_ipv4=CONNECT_HOST_IPV4,
            connect_host_ipv6=CONNECT_HOST_IPV6,
            force_ttl=HOTSPOT_DISGUISE_TTL if HOTSPOT_DISGUISE else None,
            rewrite_user_agent=(
                HOTSPOT_DISGUISE_USER_AGENT if HOTSPOT_DISGUISE else None
            ),
        )
        asyncio.create_task(server.run())

        await stats.render_forever()

    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("Shutting down.")
        wpad_server.shutdown()
    finally:
        ios_runtime.end_background_task()
