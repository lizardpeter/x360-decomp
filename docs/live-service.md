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

## Status

Run 48514428013 (create-profile capture) shows the original XNet on the hosted link:

* XAM attaches, sees the link come up, and leases 10.36.0.100 over DHCP (DISCOVER, OFFER, REQUEST,
  ACK), then announces itself with gratuitous ARP, joins IGMP groups and sends UPnP discovery.
* Getting there took three fixes found in the original code: the link must be down until the
  first attach (IpConfig runs before IpStart and records the state it sees); it must carry 0x10000
  once known (the DHCP timer, retail 8175F700, waits for it); and the recompiler needed the
  simplified condition register forms (`crmove` in the DHCP transmit path).
* No Live traffic yet. The dashboard still says "Connect your Xbox 360 to the Internet": the
  original XLiveBase starts a Live logon (`CXLiveLogon::LogonConnect`, an async message to
  XLiveBase) only for a request that names Live-enabled users, and the profiles made so far are
  offline (`XAMACCOUNTINFO` flags without 0x20000000, no online XUID, domain, realm or key).

The live-signin capture now provisions a Live profile (services/live/accounts.py) and signs it in
from the Guide. Before the original logon task sent anything, four hosted-console faults had to
be fixed in the SDK, each found in the original code:

* XeKeysSecurityGetDetected/GetActivated were stubs, so XamUserLogonEx saw active security counter
  measures and made the logon offline and machine-account only.
* The user retail flags (XConfig 3/0x0C) were a constant without 0x04, so the logon task found the
  Microsoft user notice not accepted ("MUN not accepted") and forced offline. The flag words are
  now kept in `<user root>/xconfig` and ExReadModifyWriteXConfigSettingUlong works on them.
* The hosted launch handshake skipped XAM's post-load title step (8169ED78), so XAM logged on for
  title 0 and XNet's Logon refused it (0x80150013).
* XNet seals the machine account with the console's key 0x17 (XnpSaveMachineAccount); the hosted
  console now keeps its own key in `<user root>/console_key`.

Run 48733056442 then shows the original client getting a machine account from XMACS, logging the
machine account on (AS), and asking for a ticket to the security gateway (TGS, `sg/S0`). The
service answers the TGS with padata 215, the XKERB_PA_XENON_SERVICE_ADDRESS3 block that
KerbVerifyXenonServiceAddressPreAuth reads (0xB8 bytes under the TGT session key's nonce key,
usage 1202), granting every user and service.

Two more kernel stubs stood in the way and are now hosted in the SDK: XexSetLastKdcTime (its
stubbed return made XkerbVerifyTgsReply refuse every service ticket, logon 0x8015190A) and
XeCryptBnDwLeDhModExp (the Diffie-Hellman value for the gateway key exchange; without it the
gateway logon never started, logon 0x80150007). Run 48765234684 shows the original XNet sending
its console-to-gateway key exchange (CKeyExHdr type 0x0258, a 0x8058 Diffie-Hellman entry and a
0x8258 AP-REQ for `sg/S0`) to the service's port 3074. The service now answers it (services/live/gateway.py, layouts and key derivation read from
IpXmitKeyExXbToSg, IpRecvKeyExSgToXb, XkerbVerifyApReply and CXnIp::SecRegSetKey): it opens the
AP-REQ, checks the authenticator's HMAC-SHA checksum over the header and Diffie-Hellman entry,
and replies with type 0x0358, its own Diffie-Hellman value, AES keys (flag 0x0400), the 0x20
encrypted header bytes and an AP-REP whose subkey is the HMAC of its own header. Two more kernel
stubs the answer depends on are hosted: XeCryptBnDwLeDhInvalBase and XeCryptBnDwLeDhEqualBase.

Run 48802507097 shows the console accepting that answer (the Diffie-Hellman check passes and the
AP-REP verifies) and moving on to secure datagrams on the association (services/live/xsp.py; the
format is read from IpXmitXsp, IpDecrypt, IpRecvXsp and GetXspInfo and checked against the
captured datagrams in tests/data). It sends a pulse secure message, then opens a TCP connection
through the gateway to service port 25 and retransmits the SYN at 3 and 6 seconds; with no
answer, it deletes the association after 15 seconds. The logon itself fails with 0x80151925 in
CXLiveLogon::CheckStoragePackageTask: the console has no system manifest and cannot read the Live
Hive value `SMRevision`, which XAM fetches from a Live service (_XLiveHiveGetConfig). The gateway
now terminates TCP on the association. Run 48823112488 shows the console accepting the gateway's
SYN-ACK and sending `POST /liveinfo/GetLiveConfig.ashx` (xon/19, platform "xenon"); the service
answers it (services/live/liveinfo.py) with the Live Hive, and other requests get an explicit 501.

What remains for the user logon to pass CheckStoragePackageTask: the console needs its system
manifest. XAM looks for `system.manifest` in the system extended partition
(`\Device\Harddisk0\SystemExtPartition`, loose `$SystemUpdate` files) and compares its revision
(0x126D69EB6CF3737C in the 17559 update) with the Live Hive's `SMRevision`; without a manifest
the task fails whatever the Live Hive says. The 17559 system update zip in the project inputs
carries that `system.manifest` and the rest of the partition's files; hosting the partition is
the next step, and `server.py --system-manifest` takes the same file for `SMRevision`.

That partition is now hosted (tools/stage_system_ext_partition.py, SDK `title.system_ext_root`).
Run 48904896417 shows the Live Hive answer reaching XAM (the logon result moves from 0x80151925
to 0x80151924, the no-manifest branch) and the package manager mounting the partition and
opening system.manifest, but refusing it: XeKeysVerifyRSASignature was a stub. The manifest is
signed with key index 0, the 17559 hypervisor's constant key at HV + 0x108B8; the SDK now hosts
that check.

With the kernel's version, XEX header checks and device-name translation hosted (run
48935903579), the manifest is accepted and every package it lists validates, including the four
FFFE07DF content packages. The partition also holds modules with code (dash.ExtraAVCodecs.xex,
Xam.Community.xex) that are not recompiled; the SDK now refuses to load those explicitly instead
of attaching their raw images. Retail XAM answers a failed system module load
(XDemUpd::ReportLoadFailure) by deleting the update and returning to firmware (run 48941132663),
so those modules are now recompiled with the dashboard (tools/stage_system_ext_modules.py, import
tables in analysis/sep_*_17559/). The Live Hive also carries an empty `SOMRevision`: the
service publishes no system online manifest (it would need Microsoft's signature). XAM reads "0"
as the running build (4497) and then asks for
`<UpdateUriRoot1>/fffe07d1/manifests/4497/system.online.manifest`; that run (48955274566) ended
the logon with 0x8015192A. An empty revision matches a console that has applied none.

With every partition module recompiled the console keeps its update, and choosing the profile
runs the original logon to the end of CheckStoragePackageTask (run 48961636980). The dashboard
then shows the original "Update Failed: A system update is required to sign in to Xbox Live"
message: XampDemandUpdateRefreshManifestDuringLogon (8168BD30, task 8168D070) needs a system
online manifest object even when the revisions match. It loads a cached one (8168C280) or
downloads one (8168CC38, CGenericDownloader), and validates it as a CXamUpdateManifest ("xonm"
body, XMNP header, the same key 0 signature as system.manifest). The logon result is 0x8015192A.
A console that has signed in keeps the manifest Live named in its system auxiliary partition
(`\\sap\\online\\system.online.manifest.<revision>`) and loads it from there (8168C280). The
project now pins a genuine cached one (target.toml `system_online_manifest`, revision
0D1C80138EC7534F, verified with the same system key 0 as system.manifest).
tools/stage_system_aux_partition.py stages it, the SDK mounts it at
\\Device\\Harddisk0\\SystemAuxPartition (`title.system_aux_root`), and
`server.py --system-online-manifest` names its revision in SOMRevision.

Run 48989618534 showed that the revision XAM compares with is not read back from that cache at
boot: it is empty, so XAM downloads the manifest Live names from `UpdateUriRoot1`, as a console
did at its first logon of every boot. The service now names `UpdateUriRoot1` =
`http://download.xbox.com/content` and serves the manifest at
`/content/fffe07d1/manifests/<revision>/system.online.manifest` on TCP port 80 (+ offset). The
SDK's virtual router now carries TCP to the service address (download.xbox.com resolves there),
which it used to refuse.

Run 48994260859: the console records the revision, loads the cached manifest, and at the next
logon the revisions match and CheckStoragePackageTask passes. The logon then looks up
nexus.passport.com (the Windows Live ID step, 0x80151103 without it) and XAM loads
Guide.TFA.xex from the partition, which now joins the recompiled partition modules.

Guide.TFA is the Windows Live sign-in app (accountcreation\tfa). Its Lua chunks are stored
LZX-compressed and read through the kernel's LDI exports, which the SDK now implements; with
them, and XAM's one vavguw recompiled, its scripts run (run 49056494616). It loads the member's
stored Windows Live credentials (XamProfileLoadWindowsLiveCredentials) and, finding none,
stops with "hr=0x800700e8 location=tfautil.cpp:845" and Lua's panic (STOP 0).

So the original 17559 logon needs a Windows Live ticket, and it gets one over HTTPS.

The service now answers it (services/live/web.py, liveid.py, xsig.py):

- Port 443 (+ offset) speaks TLS under a certificate from a CA the service makes for each
  install (services/live/state, not in git). The console's TLS client keeps no web roots: when a
  handshake reaches the server certificate, XHttp (81773940) sends it to Xbox Live,
  POST /xsig/ValidateCertificate.ashx (service 12), and continues only if Live accepts it. The
  service accepts exactly the certificates its CA issued, so the console needs no patch.
- The Live ID client (MSMSGS, state machine 8199AA88) then reads the federation metadata and the
  OpenID configuration, registers the console's device credential (DeviceAddRequest) and gets a
  device token (RequestSecurityToken, UsernameToken devicesoftware). Run 49080222050 completed
  all of these against the service.
- The member's Windows Live credentials come from the profile's preset
  (XamSetUserPresetWindowsLiveCreds, the test account test@xboxlivetest.com / testing123 made by
  `services/live/accounts.py`). With them the Live ID client takes OAuth tokens for the member
  (scopes msac.xboxlive.com MBI_SSL and XUACS.XBOXLIVE.COM MBI, run 49132478000).
- The member's Kerberos logon (gamertag@xbox.com) is keyed with KerbComputeCompoundIdentityKey:
  the RFC 4757 HMAC-MD5 checksum (usage 1024) of the machine TGT's session key under the
  member's key. The AS-REQ carries the machine TGT (padata 130, a SEQUENCE OF Ticket), the
  timestamp and the encrypted passport ticket (padata 218, usage 1206) under that key, and the
  console opens the AS-REP with it. Run 49142802883 got the member's TGT and gateway ticket.
- The console then adds the member to its gateway association (secure message 0x0553, the
  member's AP-REQ, IpXmitSecMsgChangeUsers); the gateway checks the AP-REQ and acknowledges
  with 0x0653 carrying the request id (run 49146589595).
- Next the console opens the Connection Server (CXLiveCsConnection, service port 26, a
  persistent binary link, services/live/connsrv.py) with CsConnectMessage (type 100). The
  service answers it with type 301, the connect reply (0x1C bytes, result 0). Run 49153462007
  connected; other Connection Server requests have no handler yet.
- Then presence: Alive, POST /xpnfront/xpresence.srf (schema ordinal 2, service 1,
  services/live/presence.py). The service answers S_OK with empty friends and block lists.
- With the logon answered, XAM's CoroutineScheduler runs coroutines on micro fibers. Their
  context switch (817F4A90) ends in KeSetCurrentStackPointers, continuing on another fiber's
  call stack, which recompiled code cannot do; it faulted in RunCycleInFiber with another
  fiber's registers (run 49167250517). The SDK now runs each micro fiber on a host fiber
  (shim XamSwitchToMicroFiber, bound in the XAM module manifest), implements
  MmDoubleMapMemory and MmUnmapMemory, which map a coroutine's stack pages, and page-aligns
  guest stack bases and limits as the console's are.
- Run 49178968145: the member signs in to Xbox Live on the project's service (XamUserLogon with
  the Live flags returns 0) and the dashboard shows the gamertag. The dashboard then asks for
  services the project does not answer yet (/xstats/enumtitles.ashx, /xstats/syncsettings.ashx,
  /xuacs/XeUserGetAgeGroup.ashx, /xsts/xsts.svc/IWSTrust13) and shows "Some Xbox Live content is
  temporarily unavailable" (8b010002).
- The dashboard asks for them only for a user XamUserGetSigninState reports as signed in to
  Live (2). The service now answers them (services/live/userservices.py, xsts.py): the age group
  (adult, the group the dashboard does not restrict), the titles played (none for a new
  account), profile settings sync (kept per member and title in services/live/state), and XSTS
  tokens: a WS-Trust 1.3 response whose RequestedSecurityToken, the part XAM keeps, is a SAML 2.0
  assertion the service issues and records for the relying party.
- Run 49196088727: the member stayed on Live for 28.5 s; then the console deleted its gateway
  association (reason 6) and the Guide offered "Connect to Xbox Live". The console ends an
  association it has heard nothing on for its timeout (SecRegProbe) and does not pulse it once
  it is up, so the gateway now pulses every association every 10 s (the interval its key
  exchange gives the console).
- Run 49200503446: with the pulses the member stays on Live; the Guide's profile blade carries the
  gamertag with Friends, Party and Messages, and no longer offers "Connect to Xbox Live". The
  harness now reads that blade turned upright, since the Guide writes the gamertag down it.
- The home still shows the built-in offline channel: the hub's channels come from an Epix
  manifest the dashboard downloads from the Live Hive's EpixXManUriRoot and
  EpixXManManifestUriPath, which the service names. Run 49205560497: the Live step passes
  (gamertag read from the Guide blade) and the dashboard asks for
  `http://manifest.xboxlive.com/epix/en-US/dashhome.xml` every minute. The service now answers
  with its own home (services/live/epix.py): disc tray, the member's profile, pins and recent on
  home; the libraries in games, video and apps (marketplace slots disabled, as the service has
  none); the settings channel; the dashboard's built-in social channel.
  /Lists/QueryDownloadQueues.ashx answers with no queues.
- Run 49214004918: the dashboard downloads that home and refuses it. Its Epix reader (dash
  9232F518) returns 8B010008: the download is opened with flags 0x723, whose 0x100 bit makes
  9231CC70 check the file's XSigner signature through XamVerifyXSignerSignature (XAM ordinal
  0xB4A), and an unsigned file fails (800B0100 is let through only with flag 0x2000, which the
  retail path never sets). The homepage manager then loads dashhome-offline.xml again. A home
  manifest the 17559 dashboard accepts must carry Microsoft's XSigner signature, so the service
  cannot supply one; a genuine signed dashhome.xml, or an enhanced-build change to the
  verification, are the two ways forward.
- The enhanced build takes the second (records/patches.tsv `metro_unsigned_epix_home`,
  enhanced/metro_unsigned_epix.hpp): with X360_METRO_UNSIGNED_EPIX=1 the Epix home download
  also carries the dashboard's own unsigned-content flag 0x2000, so 9231CC70 accepts 800B0100.
  The faithful build is unchanged. The live-signin capture opts in.
- The genuine home: http://epix.xbox.com/epix/en-US/dashhome.xml still answers (18,898 bytes,
  a 0x130-byte XSigner header that is all zero, then the post-2024 home: HOME, SOCIAL, SETTINGS).
  Given it (--epix-home), the service drops the blank header and serves the XML; a signed copy
  ("YTGR" header) would be served unchanged. It is an original, kept out of git.
- Run 49230357731: the dashboard reads the genuine home (status 0) and shows it: home and
  settings channels, Open Tray, My Pins, Recent, My Games, My Apps, the "next-gen" promotion.
  Still missing: the two promotion images (on cms-assets.xboxservices.com and
  download-ssl.xboxlive.com), and the home's system extensions, which the console then asks
  download.xbox.com for by SHA-1 from the system online manifest:
  /content/fffe07d1/files/060704740E5A28EBA145EAAAF9EC6B427F9D430D/luaext.xex and
  /content/fffe07d1/files/908E27CB2FDD32E63A41A4A062048F8522D27C8D/Dash.Social.lex (the social
  channel). The service does not have them; both are answered 404.
- Layouts: the service stages genuine Live content (tools/stage_live_content.py ->
  build/live-content, `--live-content`) and serves one Epix layout at a time:
  `service` (its own home), `current` (epix_dashhome_en_us) and `classic` (epix_classic, the
  bing/home/social/games/movies & tv/apps/settings hub with its images, from
  konroi/XboxArchive). `--epix-layout` picks the default; `python3 services/live/epix.py
  --content build/live-content <layout>` writes state/epix-layout, which the service reads on
  each request, so a running console switches at its next poll (about a minute). The `2012`
  layout (epix_2012) is a 2012 hub from Elijiahwrapper/metro.early.io with the 136 of its 164
  assets epix.xbox.com/shaXam still serves; its video and apps channels use templates (template11,
  19) 17559 no longer carries. The live-signin capture shows `2012`.
- Run 49326286621: the `2012` hub shows (bing, home with its 2012 tiles and images). It is a
  Microsoft test manifest, not the retail one: its channel names carry test markers ("[B]
  social", "[C] tv", "[B][C] tv", "[H] playgrounds") and its home shows "Culture: [en-US]".
- In the classic and 2012 hubs the console downloads luaext.xex, Dash.Search.lex and
  Dash.Social.lex, then sets them delete-on-close; the social channel does not appear. These are
  code modules, and this runtime runs only modules recompiled ahead of time.
- Layouts are now bundles (target.toml epix_current, epix_classic, epix_2012, epix_2011):
  dashhome.xml, assets/<asset id> and files/<path>, fetched recursively through the Epix XML
  they name. `2011` is the summer 2011 Metro preview hub the Xbox companion app shipped as stub
  data. cms-assets.xboxservices.com now resolves to the service too. The live-signin capture
  shows `2012`, then switches the running service to each layout in X360_METRO_EPIX_SHOWCASE
  and captures the home after the console's next poll (live-layout-<name>.png).
- Run 49338020705: the service switched (it answered the console's polls with 18,594, 42,970,
  43,734 and 15,762 bytes in turn), but the home kept showing the 2012 hub. The re-polls of the
  2012 manifest (201,755 bytes) ended 80072EE2 (internet timeout) in the dashboard's
  downloader although the service answered at once; the reader's status is now traced on every
  poll to see how the later ones end.
- Run 49441896468: the two 2013 home slot groups that still dropped (the hero and the welcome
  group) do not fail a condition; they carry experiment slots, <slot condition="@treatment.90000:0
  == 90001">. 17559's manifest parser takes only showcontrollerrequired and showdesc on a <slot>
  (dash 9232D7B8) and drops the whole slot group for any other attribute. Enrolling a console in an
  experiment was the service's part; this service enrols none, so it leaves treatment slots out of
  the unsigned genuine homes it serves (epix.assign_treatments) and the groups keep their ordinary
  slots. A signed file is still served unchanged.
- The 2012 layout is an export of Epix's preview server (<description>PREVIEW</description>,
  infomode "description"), which sent testers every audience's content at once. The dashboard
  showed it as such: "Culture: [en-US]" in place of the gamertag, two social hubs, six tv hubs
  tagged [C] and [B][C] (one per TV provider app), tester hubs (pre-release, playgrounds), and a
  "Gold subscription is about to expire" hero. The targeting is written into the labels: [B]/[C]/[H]
  channel tags and each slot's description3 ("Validation - Green | Current", "Subscription Tier -
  Silver", "Game Played - RockBand"). The retail service evaluated it per console; this one does
  so for its member (epix.assign_preview_audience): a retail Gold console with no TV provider app
  and no subscription ending, that has not played the targeted games. It keeps the Avatar Store
  social hub every retail manifest names and the tv hub for no provider installed, drops the
  tagged slots of other audiences, strips the tags, and takes infomode Gamertag. The 2012 home
  becomes bing, home, social, tv, video, games, music, apps, settings; no slot group is emptied.
- Runs 49419710206 and 49427498821: every EcoIsFamily() slot condition evaluated true, so each
  slot group took its family slot, and the two whose family slot opens a zune: video page stayed
  empty on the 2013 home. EcoIsFamily reads a dashboard global that 9232BBE0 sets when
  XamUserIsUnsafeProgrammingAllowed answers "no" (the <config> familymode option, its only other
  writer, never ran). XAM answers from the user's privilege bitmap, which XkerbVerifyTgsReply
  fills from the service address block: privileges 0x80-0x9F from +0x58 and 0xA0-0xFF from three
  dwords per user at +0x28. The service left them zero, so the member held no privilege at all
  (0xD4, unsafe programming, among them). The block now grants every privilege.
- Run 49407267969: each layout switch reaches the home (2013, 2012, 2011, classic, current and
  the service's own home all captured distinct). The 2012 test manifest names 27 assets on
  epix-preview.xbox.com, which no longer answers; its Lua tile packages (.lzp: the advertising
  slot, LiveTV and the XpSlot tiles) were missing, leaving those slots empty. epix.xbox.com
  serves the same content-addressed paths, so the pinned 2012 layout (layouts/2012-r2.tar) now
  carries them.
- Run 49387069279: with the online extensions cached and recompiled, every layout shows the
  bing and social tabs. Two root causes kept the home from following a layout switch:
  - The router sent the service's whole answer at once (the 2013 manifest is 176,065 bytes)
    without regard to the guest's receive window and never resent a segment, so a manifest
    fetch stalled until the downloader's 15 s timeout (80072EE2). The router now queues the
    service's bytes, sends only what the guest's window allows, frees them as the guest
    acknowledges, and resends from the first unacknowledged byte after three duplicate
    acknowledgements or its timer (250 ms doubling to 4 s); its FIN follows the last byte.
  - The reader compares the manifest's digest with the previous one (dash 9232F674) and
    reports 8B01000D, unchanged, when they match. The digest is what XamVerifyXSignerSignature
    takes from the signature, so every accepted unsigned manifest carried 20 zero bytes and all
    but the first counted as unchanged. The opt-in override (records/patches.tsv
    metro_unsigned_epix_digest) records the content's SHA-1 there when 9231CC70 accepts an
    unsigned download.
  XAM then asked for Dash.MP.Core.xex (80070490 at \\sap\\online\\20446700); it is pinned,
  cached and recompiled like the others.
- Run 49307987022: the classic hub shows (home, games, movies & tv, apps, settings; the Gold
  promotion image, Search, Need Help?, Microsoft Movies & TV, My Apps, My Games). Its bing
  channel needs Dash.Search.lex, now pinned too.
- System online extensions: download.xbox.com still serves luaext.xex, Dash.Search.lex and Dash.Social.lex by
  the SHA-1 the system online manifest names; they are pinned originals, staged under
  system-online/<SHA-1>/<name>, and served unchanged (the service checks the SHA-1, the console
  its signature).

The service answers each step as the original client reads it (tests/test_live_service.py). The hosted kernel serves the XMACS public
key (0x41) the client encrypts to; the matching private key is in `services/live/keys`. Like the
hosted console keys, it was generated for this project, protects nothing and is the same in
every install.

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
- `2013`: the retail US hub of 23 September 2013 from the Internet Archive (the only pre-2026
  snapshot of epix.xbox.com/epix/en-US/dashhome.xml): bing, home, social, games, tv & movies,
  music, apps, settings, every layout template 17559 carries, and all 100 assets still on
  epix.xbox.com/shaXam. The archived file is XSigner-signed ("YTGR"); the copy pinned here lost
  its signature bytes in upload, so it is served unsigned. The live-signin capture shows `2013`.
- Online system extensions (run 49376935927): XAM's demand-update fetcher looks for each in
  \\sap\\online\\20446700\\<name> (17559 817F5518: NtQueryFullAttributesFile, then
  XexLoadImage), reports 80070490 when it is missing, downloads it into the cache and does not
  load it in that session. The staged system auxiliary partition now carries the pinned
  extensions in that cache, as a console that has been on Live does, and the four (luaext.xex,
  Dash.Search.lex, Dash.Social.lex, Dash.MP.ContentExplorer.lex) are recompiled with the
  dashboard at guest paths sap/online/20446700/<name>.

- The Guide's gamer picture was grey because the profile had none: XAM opens tile_64.png and
  pp_64.png in the profile package and finds neither. createprofile follows XamProfileCreate with
  XamWriteGamerTile (90104A68) for title FFFE07D1 and the picture the sign-up flow holds; unless
  one was picked, the default it drew (90107FC8: n = RtlRandom % 12, picture 0x00020001+n, small
  0x00010001+n, 90109F98), one of the twelve dashboard pictures. The provisioning makes that call
  once the member is signed in. Picture -1 (tried first, run 49805804692) is not a default: XAM's
  Tiles::WriteGamerTileMessageHandler takes it as a key and the write fails 0x65B.
- hdd_gamer_pictures (target.toml) holds the 48 FFFE07D11000-1047 gamer picture packages a retail
  hard drive carried (archive.org xbox-360-blades), each a PIRS package of title FFFE07D1 and type
  00020000 whose content id matches its header. tools/stage_hdd_content.py checks and stages them,
  and the live-signin capture copies them into the console's Content tree, where the picker lists
  them.
- Purchase history: once the member is signed in, Dash.MP.Core sends POST /xbos/history.asmx/Query
  on service port 9 (methodName=PurchaseHistory, catalog-protocol Names/Values, PageSize 250), which
  got 501 until now. Dash.MP.Core reads history and catalog answers with one query engine whose
  strings are the catalog feed's (feed, entry, totalItems, numItems); the live catalog's FindGames
  answer is an Atom feed with live:totalItems and live:numItems in the http://www.live.com/marketplace
  namespace. services/live/marketplace.py answers the member's history as that feed with no entries,
  since the project's accounts have bought nothing; other history methods still get 501.
- The 2011 layout's blanks, from its dashhome.xml: the empty tile under The Guild is the Gold
  member's slot "AG: Paid Ad Placeholder" (Dashboard.Slot.Advertising.lzp, the ad service, as the
  other layouts' Sponsored tiles); the grey tile under Open Tray is a bare
  slot://Dash.MP.ContentExplorer.lex, without the scene arguments the 2012 and 2013 hubs give it;
  the pre-release hub is the Madrid (2011 update) beta channel the file carries unconditionally.
  The manifest also names afplayer.xex as a system extension, which 17559's system online manifest
  does not list. Why its Open Tray tile draws without the disc icon is not yet known.

- Every launch after the first failed (walk run 50990048743): `load_account_info` answered 8007048F
  (device not connected) and the host exited. The provisioning took the profile's device from +8 of
  XamProfileEnumerate's record, which is the account's flags; a new offline account's flags (1)
  equal the hard drive's device id, a Live account's (20000001) do not. The device is at +0x184
  (816D7950). No capture had started the same console twice; tools/walk_dashboard.py now does.

- The dashboard walk (tools/walk_dashboard.py, run 50994384398) opened every tab, tile and Guide
  page as a member. Refused there: Guide > Friends and Settings > Family (807B0194: their modules,
  Guide.Friends.xex and Dash.FamilyCenter.xex, were not on the service) and the tiles that open
  another Epix page (exl-welcomeFreebird.xml, DashGamesMP-London.xml, DashAppsMP.xml: 404).
  download.xbox.com still serves all 33 modules the system online manifest names and
  epix.xbox.com 130 pages, 112 of them with Microsoft's signature; both are now pinned
  (system_online_modules, epix_pages). Nineteen modules are recompiled, cached and served
  (tools/online_modules.py); every genuine layout falls back to the pages.

- The same walk left My Pins and the Activity Feed waiting for ever without one request, and Bing's
  search box answered 80004005. Their addresses come from Live Hive values the service did not
  name (ListServiceUriRoot, LiveServiceUrl.activity, SearchDataAnonymousURL ...).
  services/live/rest.py names them and answers with the members the originals' own message layouts
  give: pins are kept per member; the feed, cloud saves and consoles are empty; there is
  no catalogue, so searches find nothing.

- Walk run 51004476008: Friends, Party, Messages, Beacons & Activity and Add Friend open. What it
  still showed, and the causes:
  - The signed pages (DashGamesMP-London.xml, exl-welcomeFreebird.xml) arrived and were dropped.
    XeKeysVerifyRSASignature did not hold the keys of indexes 1 to 3. The hypervisor fills them
    from its own constants (HV 2E3B4-2E430); the SDK now holds them, and Microsoft's signature on
    those pages verifies with index 1. This needs no unsigned-content override.
  - Account and Privacy were greyed out (!EcoLiveTier(None)): neither the account record (+0x30)
    nor the sign-in reply's per-user flags (+0x14) gave a subscription tier. Both now say Gold,
    US, English.
  - The Guide's Community page asked for the member's messages (XPNF type 0x41F, schema 0xB02) and
    was refused; the service answers an empty list.
  - Select Music failed D0000034: minimediaplayer.xex, a flash module, was neither beside the
    dashboard nor recompiled.

- Walk run 51017200642: the Activity Feed, Family, Chat and every Guide page open. My Pins and
  search still made no request: their calls carry the member's token, and XAM's web service layer
  sends none to an http address. The web services are now named and answered over https.
  /xuacs/EnumFamilyMembers.ashx (no members) and /xbos/SubscriptionOfferEnumerate.asmx/Enumerate
  (nothing on sale) are answered too.

## On Windows: Launch Live.cmd

Until December 2026 only the Linux captures ran the dashboard signed in; the Windows package had
neither the service nor the system partitions and their modules. With the profile modules it now
ships all of it (tools/package_metro_windows.py):

- `Start Xbox 360.cmd` is all of the below in one: it prepares what is missing, then does the full boot.
- `Prepare Live.cmd` makes a private Python environment, runs `tools/metro_live.py prepare`
  (the pinned originals, staged with the tools the captures use) and starts the service once.
- `Launch Full Boot.cmd` is `Launch Live.cmd` with the original boot animation first (`--intro`).
- `Launch Live.cmd` runs `metro_live.py launch`: a fresh copy of both system partitions, the hard
  drive's gamer pictures, the member's account (issued on the first launch and kept), the service
  on 127.0.0.1 and the dashboard with the live-signin capture's options, less its traces.
- `Home Layout.cmd` lists and chooses the layouts.

Three things stood in the way of Windows:

- Dash.Search.xex (system partition) and Dash.Search.lex (online) gave native libraries that
  differ only in case, one file there. The online modules' libraries are now `dash_17559_sop_*`.
- web.py and xsig.py ran the `openssl` command. They now use `cryptography`, which refuses to sign
  certificates with SHA-1, so web.py signs the certificate body itself; the certificates have the
  same DER structure as before (compared field by field with an `openssl ca` pair).
- The default asyncio loop stops reading a UDP socket after a send to a closed console fails; the
  service uses the selector loop on Windows.

The Windows workflow builds the modules, then prepares the content and starts the service from a
copy of the package. The dashboard itself has not been seen on screen on Windows by the project:
the CI host has no Vulkan GPU.

The profile-creation capture ends with "Some Xbox Live content is temporarily unavailable"
(8B010008). That is the faithful build refusing the service's unsigned home, as described above,
not a fault of the new profile: that capture does not set X360_METRO_UNSIGNED_EPIX.

Run 50943142965, the first capture with those certificates, was refused at the Live sign-in
(8007065B): the console's TLS client took the certificate, but the CI host's cryptography 41 has
no `not_valid_after_utc`, so ValidateCertificate got no answer. xsig.py now reads the date with
either version, and the Linux workflow runs the service's tests with the packages it will use.

## Walk run 51045179678 (2026-12-22)

All 11 sessions signed in and no host died. Opens: friends, Add Friend, Party, Community, Recent,
Achievements, the media sources, Browse Games and the game pages, Account Management, Family Center
and Content Controls. The sign-in now names the running title (service address block +0x98) and the
anonymous id, tenure, subscription and family queries have answers.

Not working:

- My Pins and My Activity wait for ever, and search answers 80004005. No request leaves the console
  and no XSTS token is asked for, so the cause is inside XAM's web service layer or before it.
  Next: trace TokenRequest::GetTitleSignInStatus (816C0140) and the web service task's return codes.
- Privacy says it is unavailable: /xuacs/GetParentalControlGroupTemplates.ashx has no answer.
- Your Memberships cannot be listed, although XeSubscriptionEnumerate answers with an empty list.
- GetSubscriptionInfo is asked over and over (363 times in the home session) since it has an answer.
- The GTA V tile opens nothing; luaext.xex loads and registers for its type (LUAXZP). (It opens since the
  recompiler follows setjmp and longjmp; see "The game store and search".)
- The Apps store and Avatar Store pages stay on the spinner.

## Walk run 51127576624 (2026-12-22)

With the Epix root on https, `xtoken.py`, `XeGetAccountInfo` and the member's sign-in event in guest memory:

- My Pins opens and shows its empty page. The Activity Feed trades its tokens, asks for the feed and shows "There's no activity to show right now".
- Privacy & Online Settings opens. It showed the member as **Child**: the service had the group numbers reversed (retail: adult 0, teen 1, child 2).
- Search still ends in 80004005 (`80004005-8af3094f-a5449533`).
- A lost button press put this run's "settings" steps on the Apps page. What it called Account loading without end was Browse Apps, and the 807b0194 page was an app's tile, not Settings. `walk_dashboard.py` now reads which hub tab is lit (`@settings`).

## Walk run 51143847775 (2026-12-22)

- Account Management opens and lists Xbox LIVE Gold. Privacy shows Adult. System Settings, Profile, Preferences, Family, My Apps, My Games and Browse Games open.
- Search: 80004005 comes from the console. Dash.Search calls `XexGetModuleHandle(-1)` for its own module, to open `DashSearch.xzp#SearchAppStrings.xus` from it, and the SDK read -1 as a name's address. SDK bbf7e259 finds the module from the caller's return address, as retail 8007D320, 8007D208 and 8007B498 do.
- Browse Apps waits for ever: the only copy of `DashAppsMP.xml` left has no channels. The service now composes the page from the app tiles of the other archived pages (`epix.apps_page`): real names, pictures and commands, our selection.
- The store pages read the media catalogue (`eds.xboxlive.com/media/...`) as XML: `Marketplace.Query` sends no Accept header and calls `MPXml.ParseXml`. The service had answered JSON. An app's page (`Details?ids=...&mediaGroup=AppType`) now gets the name, title id and picture on the app's archived tile; there is no description, rating or offer to give.
- Xbox Video is a title of its own (`Title.Zune.xex`), which XAM starts in the dashboard's place. This project cannot switch titles yet. `XexVerifyImageHeaders` had reported success and left the screen black; SDK c674ef50 refuses the launch.

## Walk run 51153870107 and Windows boot 51161623813 (2026-12-22)

- Search opens from Games and Apps, with its keyboard (SDK bbf7e259). There is no catalogue, so it finds nothing. Browse Apps shows the archived apps.
- Windows, package 51153854077: the original animation played to its end, handed over, signed in, took buttons and closed with code 0. The test slows the guest's clock to a quarter while the animation plays, for software rendering.
- Xbox Video still left the screen black. XAM did take its failure path (816A0700): a request to start the dashboard, stored at loader+0x350 with the event at +0x320 (8169E120) for the loader's thread, which this host does not run. The host now watches that event and ends with code 77, and `metro_live.py` starts the dashboard again without the animation.
- Verified in walk 51165077674 (Linux) and boot 51169240813 (Windows, package 51165056263): choosing Xbox Video starts the dashboard again, signed in.
- Choosing an app that is not installed goes past its page (`Details`, answered) to the download flow, which asks for `Guide.MP.Purchase.xex`. That module is not recompiled or served, and the apps themselves are not available, so the console says the feature is unavailable (807b01..).

## Friends, presence and avatars (2026-12-22, walk run 51218335706)

The Social page shows the member's avatar beside those of the friends who are online, and Friends shows
"6 friends, 4 online" with their avatars and status bubbles. All of it is drawn by the original dashboard
and XAM; the friends are made up by the service.

- **The members.** `services/live/friends.py` holds six placeholders (`HOUSE`) every new member starts with.
  A member's list is kept in `services/live/state/friends.json`, not in git. Adding any other valid gamertag
  creates one more, who accepts at once.
- **The list** comes in the Alive reply: `i32 result, u32 version, u16 friends, u32 version, u16 blocks`, then
  per friend `u64 xuid, u16 name length, u8 status` (0 a friend, 1 request sent, 2 request received) and the
  name. XAM rebuilds its list (818DEA88) only when the version is another one.
- **Status** goes over the Connection Server on port 26 (`connsrv.py`): the console subscribes to basic
  (0x3E9) and rich (0x3EB) presence of each friend and gets data objects. A basic record is the gamertag,
  *title id*, time, session id and *state*. The last two u32 were swapped at first: XAM took the title for the
  state, FFFE07D1 has the bit of a received request, and the page keeps established friends only. It showed
  none, without an error, while every call returned six (runs 51175977651 to 51212975924).
- **Profiles** (`/xstats/readsettings.ashx`) give the gamer picture, score and the avatar, a 1000-byte
  metadata record. The members' avatars in `services/live/avatars.json` were made by the original
  `XamAvatarGetMetadataRandom` and collected with `tools/collect_avatars.py`.
- **The member's own avatar.** createprofile and the sign-in screen open XAM's avatar chooser for a member
  who has none; a member signed in by the host passed neither and stood there as a grey ghost. The host
  now calls `XamShowAvatarMiniCreatorUI(user, 0)` after the first sign-in. With 1 instead of 0 it goes on to
  createprofile's offline summary.
- **Seeing script errors.** The pages call the console through `SafeCall`, which hides errors.
  `tools/instrument_metro_lua.py` logs each one (`X360_METRO_LUA_TRACE`).

## Titles in the dashboard's place

The Avatar Store is `AvatarEditor.xex` (584D07D1), a program of its own that loads at the dashboard's
address, 92000000. A console replaces the running title; this one starts again with the other image:

1. `tools/stage_metro_titles.py` generates the title from its own small project and links it as one more
   library. Its 174 XAM imports go to the original XAM (SDK f73b28fb), as the dashboard's do.
2. The dashboard launches it with `XamLoaderLaunchTitle`. `XexVerifyImageHeaders` accepts the titles the host
   allowed and refuses the others, and XAM posts a request of type 2 with the title's id.
3. The host writes the title's name and its launch data to `<user root>/next-title` and ends with code 78.
   `tools/metro_live.py` starts it again with `X360_METRO_TITLE` and `X360_METRO_LAUNCH_DATA`.
4. The host starts the title once the same member is signed in, after `XamLoaderSetLaunchData`. Leaving the
   title, or a crash of it, starts the dashboard again (code 77).

What it took to get there and back:

- **Leaving the dashboard crashed in XAM.** The kernel ends a title in one list of notifications by priority,
  and its own entry at 0x6F000000 ends the title's threads (17559, 80066918 and 80170684). XAM's entries below
  it wait for its tasks and then free the title's memory. The SDK ran the list beside live threads, which kept
  starting tasks (SDK 23c66337).
- **Leaving the editor crashed in XAM too.** XAM writes a task's completion event straight into recycled
  memory. The SDK kept the state of an earlier event there, already signaled, so XAM did not wait for the task
  (SDK 7421ad2e).
- **Signing in again ended the console.** XAM sends its refresh token as it got it, so a `+` in it arrived as
  a space and the service refused its own token. XAM then opened the two-factor app, which had no name to
  show. Tokens are now URL-safe; the old ones are still accepted.
- **Requests of the editor:** `syncachievements` (0x70A) and `syncavatarassets` answer with none.
  `validateavatarmanifest` (0x716) must answer 1 before the editor saves (920CC5FC). The avatar itself goes to
  `syncsettings` as setting 63E80044. `writefile` (0xE02) brings the avatar's picture, kept in
  `services/live/state/avatars`.
- **The Avatar Store has nothing to sell.** Its page says it is not available, in the console's own words.
  The catalogue and the clothes were on Microsoft's servers.

## Messages and parties (2026-12-23, walk run 51363754977)

The Guide's Messages page lists, opens, answers and deletes messages, a friend's page sends one with typed
text, and inviting a friend opens a party. `services/live/messages.py` has the protocol
(`/xpnfront/xmessaging.srf`, "xon/12") and keeps the messages in `services/live/state/messages.json`.

- **How a console hears of a message.** Not over the Connection Server: the gateway sends secure message 0x0953
  with numbered values for each user (IpRecvSecMsg 81754D44). Value 3 counts the messages that came and is
  followed by the last three ids, value 11 those that went. The console asks for one to three new messages one
  by one, for more it asks for the whole list (818E3DA8).
- **The gateway knows its users** from the console's own pulses (0x0253).
- **A text message** is type 8 with flag 8. Property 0x06C4 is the text: a u16 length, UTF-8 and a NUL.
  Property 0x04C5 is a u32 1. The Guide sends 0 for how long it stays: the service makes it 30 days.
- **The service's own members** answer a text once, saying that they are placeholders. A new member finds a
  welcome message. Party invites (type 12) are kept, but nobody comes.

## Beacons and My Activity (2026-12-23, walk run 51433319647)

The Guide's Beacons & Activity (`Guide.Beacons.xex`) has three pages: My Beacons, My Activity and Friends'
Activity. `services/live/beacons.py` answers them, through the routes in `rest.py`.

- **Where the formats come from.** The module's `lua` resource holds its scripts as one packed file: `1B 4C 75 78`
  ("Lux"), the header of Lua 5.1, section 5 (LZX with a window of 128 KB, in blocks of 32 KB) with section 2 (every
  string once) and section 3 (the functions), then section 4, the code. `beaconsservice.lua` has each address and
  the layout of its answer.
- **My Activity lists what a member really started.** The console asks for a member's achievements at each start
  of a title (0x70A), and the service notes it in `state/activity.json`. My Beacons reads the same answer, so a
  title with a beacon keeps its place in it.
- **Beacons** are kept in `state/beacons.json`, three for each member. Two of the service's own friends have one.
- **Titles' names travel as UTF-8.** The schema of 0x800 has characters of 16 bits, but on the wire they are one
  byte each, without an end mark, as in the paths of `readfile.ashx`. Sent as UTF-16, only a first letter showed.
- **Sharing to social networks** has no service behind it. The beacon is set, and the page says that it can't be
  shared. The button under that text reads "%s\nsigned in to Xbox Live" instead of "OK": the online modules
  (20446700) ask XAM for common string 117, and in 17559's `huduiskin.xex` "OK" is 121. Both files are the originals,
  so this stays as it is.
- **Pictures of games** are asked for with `readfile.ashx` (`//global/t:4d5307e6/icon/0/8000`). The service has none.

Setting a beacon with sharing on stopped the console. The page raises a Lua error there and catches it, but only
`dash.xex` had its `setjmp` and `longjmp` named for the recompiler. In the nine other modules that have them, XAM and
the Avatar Editor among them, `longjmp` put the registers back and returned to its caller. The recompiler now finds
both by their code (SDK 69e7a472). The stop report also read its return addresses from a word nobody writes
(SDK 2a384194).

## The game store and search (2026-12-24)

`services/live/catalogue.py` lists 229 products: the games, films and shows whose tiles are on the archived
pages and whose picture is staged. `services/live/genres.py` adds each game's genres and publisher. The
store's own filing, descriptions, dates, ratings, prices and add-ons are not archived, and none are made up:
lists are in order of name whatever order is asked for, and Themes, Gamer Pics and Videos are empty.

Four services read it:

- **Recommendations, details** (`eds.xboxlive.com/media`): the tiles on Games and TV & Movies, "All
  Recommendations", film and show pages. Every catalogue item also needs
  `settings.xboxlive.com/settings/feature/backcompat/settings/360titles` (Dash.BCTitles), the list of titles
  that play on Xbox One; without an answer the tiles wait for ever.
- **Browsing and game pages** (`marketplace.xboxlive.com/marketplacecatalog/v1/product`, plain HTTP). The Live
  Hive value `FASTEnabled` chooses it. The dashboard's reader for the older
  `catalog.xboxlive.com/Catalog/Catalog.asmx` looks for a member the feed never had, so its pages came without a
  name. The gallery is `slideShows/slideShow/image`; the genre comes from `categories/category` with system 3000.
- **Search** (`/media/<locale>/crossMediaGroupSearch?q=`). Dash.Search.xex has its own XML reader: the root must
  be `Response` (9AD6E218); an item needs MediaItemType, ID, Name and, for a game, `ItemTypeId`, the store's
  number for its kind (9AD64630); the count is the sum of `Totals/ResultCounter/MediaItemTypes/ResultCounter`;
  a picture is taken from `ResizeUrl` with `&format=jpg` added, for the use in `Purposes/Purpose`.
- **Suggestions while typing** (`SearchAutosuggestURL`, by default `ssl-api.bing.com/qsonhs.aspx`), JSON in
  Bing's form: `AS/Results/Suggests/Txt`.

Also seen: the GTA V tile opens its app, whose characters and pages work; its trailers (WMV files on
epix.xbox.com) are not archived, and after one fails the hub hides the names of its other tabs until the
dashboard starts again.

**Closing for Xbox Video, Xbox Music or a game crashed now and then (twice in about eleven tries here, never in twenty since)** (SIGSEGV in
XMsgCompleteIORequest 816A2588). XAM's terminate notification 81696328 sends its apps messages, waits for each
answer and then frees the title's memory. XAM's allocator (816E5F10, 816B8190) gives title memory to any thread
that is not the system's, and the SDK ran the notifications on a title thread. So the object of a message was
freed while the thread that had answered it was still using it. On the console the loader's own system thread
runs them; SDK dc19d16f does the same.

**First run on a real Windows PC with Intel graphics (27 December 2026).** Two faults:

- **Every restart of the dashboard ended it.** Intel's driver 32.0.101.9261 crashes inside `vkDestroyDevice`
  (IGCIT issue 1674), and the launcher took the crash for the end. The validation layer finds nothing wrong
  with our shutdown. SDK d0686ac7 leaves the device to the end of the process on Intel's Windows driver. The same
  path, forced on Linux, survived four restarts of four; it has not been run on Intel hardware here.
- **The Guide asked for an email and a password.** The host signed the profile in 20 seconds after Home. Until
  then the profile has no Windows Live account, so choosing it in "sign in or out" opens Guide.TFA. The sign-in
  now starts as soon as Home appears: Live answers after about 2 seconds, on the first start after about 8.
