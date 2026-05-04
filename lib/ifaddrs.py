# Cross-platform getifaddrs wrapper.
# Originally adapted from https://stackoverflow.com/a/30495952/1204143
# Extended to support Linux/musl (iSH on iOS) in addition to Darwin (Pythonista).

import collections
import socket
import sys
from ctypes import (
    CDLL,
    POINTER,
    Structure,
    addressof,
    byref,
    c_char,
    c_char_p,
    c_int,
    c_ubyte,
    c_uint,
    c_ushort,
    c_void_p,
    cast,
    create_string_buffer,
    memmove,
    memset,
    sizeof,
)
from ctypes.util import find_library

# ---------------------------------------------------------------------------
# Platform detection
# ---------------------------------------------------------------------------

# Darwin uses BSD sockaddr layout (1-byte sa_len + 1-byte sa_family).
# Linux (incl. iSH/musl on iOS) has no sa_len; sa_family is a 2-byte ushort.
_IS_BSD = sys.platform in ("darwin", "ios") or "bsd" in sys.platform


# ---------------------------------------------------------------------------
# sockaddr structures
# ---------------------------------------------------------------------------

if _IS_BSD:

    class SockaddrIn(Structure):
        _fields_ = [
            ("sin_len", c_ubyte),
            ("sin_family", c_ubyte),
            ("sin_port", c_ushort),
            ("sin_addr", c_ubyte * 4),
        ]

    class SockaddrIn6(Structure):
        _fields_ = [
            ("sin6_len", c_ubyte),
            ("sin6_family", c_ubyte),
            ("sin6_port", c_ushort),
            ("sin6_flowinfo", c_uint),
            ("sin6_addr", c_ubyte * 16),
            ("sin6_scope_id", c_uint),
        ]

    class Sockaddr(Structure):
        _fields_ = [
            ("sa_len", c_ubyte),
            ("sa_family", c_ubyte),
            ("sa_data", c_char * 14),
        ]

else:  # Linux / musl

    class SockaddrIn(Structure):
        _fields_ = [
            ("sin_family", c_ushort),
            ("sin_port", c_ushort),
            ("sin_addr", c_ubyte * 4),
            ("sin_zero", c_ubyte * 8),
        ]

    class SockaddrIn6(Structure):
        _fields_ = [
            ("sin6_family", c_ushort),
            ("sin6_port", c_ushort),
            ("sin6_flowinfo", c_uint),
            ("sin6_addr", c_ubyte * 16),
            ("sin6_scope_id", c_uint),
        ]

    class Sockaddr(Structure):
        _fields_ = [
            ("sa_family", c_ushort),
            ("sa_data", c_char * 14),
        ]


class Ifaddrs(Structure):
    pass


Ifaddrs._fields_ = [
    ("ifa_next", POINTER(Ifaddrs)),
    ("ifa_name", c_char_p),
    ("ifa_flags", c_uint),
    ("ifa_addr", POINTER(Sockaddr)),
    ("ifa_netmask", POINTER(Sockaddr)),
    ("ifa_dstaddr", POINTER(Sockaddr)),
    ("ifa_data", c_void_p),
]


# ---------------------------------------------------------------------------
# libc loading — try platform-specific names, then fall back to find_library.
# ---------------------------------------------------------------------------

def _load_libc():
    candidates = []
    if _IS_BSD:
        candidates.append("libSystem.dylib")
    else:
        # musl (iSH/Alpine), then glibc
        candidates += [
            "libc.musl-x86.so.1",
            "libc.musl-x86_64.so.1",
            "libc.musl-aarch64.so.1",
            "libc.so.6",
            "libc.so",
        ]
    for name in candidates:
        try:
            return CDLL(name, use_errno=True)
        except OSError:
            continue
    found = find_library("c") or ("libSystem.dylib" if _IS_BSD else None)
    if found is None:
        raise OSError("Unable to locate libc on this platform")
    return CDLL(found, use_errno=True)


libc = _load_libc()
libc.getifaddrs.restype = c_int
libc.getifaddrs.argtypes = [POINTER(POINTER(Ifaddrs))]
libc.freeifaddrs.argtypes = [POINTER(Ifaddrs)]
libc.inet_ntop.restype = c_char_p
libc.inet_ntop.argtypes = [c_int, c_void_p, c_char_p, c_uint]


def _errno():
    # ctypes exposes the per-thread errno via get_errno (set with use_errno=True above).
    from ctypes import get_errno
    return get_errno()


# ---------------------------------------------------------------------------
# sockaddr → (family, address) decoding
# ---------------------------------------------------------------------------

SocketAddress = collections.namedtuple("SocketAddress", "family address")
Interface = collections.namedtuple("Interface", "name flags addr netmask dstaddr")


def _read_family(sockaddr_p):
    """Read the address family from a sockaddr*, accounting for BSD vs. Linux."""
    if _IS_BSD:
        # First byte is sa_len, second is sa_family.
        sa = cast(sockaddr_p, POINTER(c_ubyte * 2)).contents
        return sa[1]
    else:
        # First two bytes are sa_family (host-endian ushort).
        return cast(sockaddr_p, POINTER(c_ushort)).contents.value


def copy_zerofill(dstobj, srcptr, srclen):
    dstlen = sizeof(dstobj)
    memset(addressof(dstobj), 0, dstlen)
    memmove(addressof(dstobj), srcptr, min(dstlen, srclen))
    return dstobj


def get_sockaddr(sockaddr_p):
    if not sockaddr_p:
        return None

    family = _read_family(sockaddr_p)

    # On BSD we have sa_len; on Linux we don't, so use the structure size as the
    # canonical copy length (kernel always writes a full struct).
    if _IS_BSD:
        sa_len = cast(sockaddr_p, POINTER(c_ubyte)).contents.value
    else:
        sa_len = (
            sizeof(SockaddrIn) if family == socket.AF_INET
            else sizeof(SockaddrIn6) if family == socket.AF_INET6
            else sizeof(Sockaddr)
        )

    if family == socket.AF_INET:
        sin = copy_zerofill(SockaddrIn(), sockaddr_p, sa_len)
        buf = create_string_buffer(16 + 1)
        libc.inet_ntop(family, byref(sin.sin_addr), buf, 16 + 1)
        return SocketAddress(family, buf.value.decode())
    elif family == socket.AF_INET6:
        sin6 = copy_zerofill(SockaddrIn6(), sockaddr_p, sa_len)
        buf = create_string_buffer(46 + 1)
        libc.inet_ntop(family, byref(sin6.sin6_addr), buf, 46 + 1)
        return SocketAddress(family, buf.value.decode())
    else:
        # Link-layer / unknown family — return raw bytes for diagnostics.
        raw = cast(sockaddr_p, POINTER(c_char * sa_len)).contents.raw
        return SocketAddress(family, raw)


def get_interfaces():
    ifaddr_p = POINTER(Ifaddrs)()
    ret = libc.getifaddrs(byref(ifaddr_p))
    if ret < 0:
        raise OSError("getifaddrs failed: errno=%d" % _errno())

    interfaces = []
    head = ifaddr_p
    try:
        while ifaddr_p:
            ifaddr = ifaddr_p.contents
            interfaces.append(
                Interface(
                    ifaddr.ifa_name.decode() if ifaddr.ifa_name else "",
                    ifaddr.ifa_flags,
                    get_sockaddr(ifaddr.ifa_addr),
                    get_sockaddr(ifaddr.ifa_netmask),
                    get_sockaddr(ifaddr.ifa_dstaddr),
                )
            )
            ifaddr_p = ifaddr_p.contents.ifa_next
    finally:
        libc.freeifaddrs(head)
    return interfaces


if __name__ == "__main__":
    for iface in get_interfaces():
        print(iface)
