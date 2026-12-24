"""Socket address type shared by the mDNS and WSD transports."""
from __future__ import annotations

# ``recvfrom`` / ``recvmsg`` return ``(host, port)`` on an AF_INET
# socket and ``(host, port, flowinfo, scope_id)`` on an AF_INET6 one.
SockAddr = tuple[str, int] | tuple[str, int, int, int]
