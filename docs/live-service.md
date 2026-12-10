# Network and the project's own Xbox Live service

The goal is a dashboard that behaves as if it were online, against a Live service this project
runs, never Microsoft's.

## Where the hosted boundary is

The original 17559 XAM carries the console's entire network stack: Ethernet and ARP (`CXnEnet`),
IP, UDP and TCP (`CXnIp`, `CXnSock`), DHCP and DNS, Kerberos logon (`CXNetLogonTask`) and the
secure gateway. It reaches the hardware only through ten kernel exports, `NicAttach` to
`NicSetOpt` (xboxkrnl ordinals 0x201 to 0x20B). Those are hosted in the SDK fork
(`src/kernel/xboxkrnl/xboxkrnl_nic.cpp`), so every protocol above them is the original code.

The contract comes from the retail debug kernel (`NicAttach` 80104D20, `CNicEmac::NicRecvInterrupt`
80107018) and the XAM callers (`CXnBase::BaseStart` 8186CEB0, `BaseNicRecvCallback` 8186C198 in the
2015 reference build):

| Item | Meaning |
|---|---|
| `NIC_ATTACH_INFO` (0x1C) | +0 adapters wanted (bit 0 wired, bit 1 wireless), +4 receive filter, +8 context, +0xC receive, +0x10 transmit complete, +0x14 link change |
| Receive filter | bit n accepts class n: 0 other station, 1 first unicast address, 2 second, 3 joined multicast, 4 broadcast. The system stack attaches with 0x14, a title stack with 0x1A |
| `NicSetUnicastAddress(adapters, addr, first)` | the system stack sets the second address, a title stack the first |
| Callbacks | run in the adapter's DPC at DISPATCH_LEVEL: receive(context, frame, length, 1, class), transmit complete(context, packet), link change(context) |
| Options | 0x2731 receive filter, 0x2733 attached adapters |
| Link state | XNET_ETHERNET_LINK_* bits plus 0x10000 once the PHY has reported the link; the hosted wired link is down until the first attach, then 100 Mbit/s full duplex (0x1000B). XNet's DHCP timer (retail 8175F700) waits for 0x10000 |

XAM reads the station address from XConfig secured setting 0x0001. The hosted console's address
is `kernel.mac_address`, else one generated once (locally administered) and kept in
`<user root>/mac_address`.

## The router

On the other side of the cable is a host router (`src/kernel/net/virtual_router.cpp`):

* 10.36.0.1 is the gateway and DNS server; DHCP leases from 10.36.0.100.
* Names under `xboxlive.com` and `xbox.com` resolve to 10.36.0.2, the service address. Every other
  name is NXDOMAIN.
* UDP to 10.36.0.2:port goes to `kernel.live_host` at port + `kernel.live_port_offset`
  (defaults 127.0.0.1 and 0); replies come back from 10.36.0.2:port. IP fragments are joined
  and large replies fragmented to the 1500-byte MTU.
* TCP is refused with a reset; other destinations are dropped and logged (`NET` lines).

Live itself runs over UDP: Kerberos on 88 and the secure gateway on 3074, and the services behind
the gateway travel inside that tunnel.

## The service

`services/live/server.py` is the project's Live service. The CI captures start it with offset
20000 and pass `--kernel.live_port_offset=20000`; its log is kept as
`profile-create-live.log` next to the network lines (`profile-create-network.log`).

Run it locally the same way:

```
python3 services/live/server.py --port-offset 20000
dash_17559 ... --kernel.live_port_offset=20000
```

Protocol steps are added as the original XAM's requests are observed, in the order it sends them:
machine account (XEMACS), Kerberos AS (XEAS) and TGS (XETGS), then the gateway.
