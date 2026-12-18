# Encryption Scanner

Scans subnets, address ranges and hosts for ports that offer encryption, then works out
which protocol versions, ciphers, key exchanges and features each one supports: SSL/TLS
(SSL 2.0 to TLS 1.3, directly or via STARTTLS), SSH, RDP, IPsec IKE, SMB, SQL Server,
Kerberos, VNC, IPMI, SNMP, OpenVPN, PPTP, DTLS, QUIC and WireGuard. It also flags services
that offer no encryption at all, such as plain-HTTP logins, the storage services of NAS
systems, the video streams and management ports of IP cameras, the message brokers,
databases and phone systems of corporate networks, smart home devices, and the admin APIs and
home automation hubs that answer without a login. Results appear in a web
dashboard, and you configure scans from that dashboard too. A separate **Probe** tab
port-scans a single host (TCP and UDP) and adds what it finds to the scan targets.

The app has **no npm dependencies**. Every handshake is built and parsed byte by byte in
JavaScript (`src/tls/`, `src/ssh/`, `src/smb/`, ...). That way old protocols and ciphers can
still be detected after OpenSSL and Node have dropped them. `node:crypto` is used only for
primitives: random bytes, hashes and fingerprints, key-exchange public values, the AEAD and
HKDF steps needed to decrypt TLS 1.3 / QUIC handshakes, and X.509 signature checks for
chain validation. The exceptions are the checks that look inside an HTTPS or LDAPS
connection (HSTS, admin APIs, WinRM logins, AD certificate enrolment, LDAPS channel
binding), which use Node's own TLS client. Cipher analysis never depends on it.

## Screenshots

Scan of `www.google.com` on ports 80 and 443. The name resolves to eight addresses. On 443
each address presents a different certificate when no server name is sent, which counts as
an endpoint of its own, so the scan found 24 endpoints, three on each address.

**Overview:** summary counts, protocol support, grades, the most common findings and
post-quantum key exchange. At the top of every tab, one bar shows the progress of port
discovery and another that of port analysis.

![Dashboard overview](docs/screenshots/overview.jpg)

**Results:** one row per IP address. An address with several endpoints shows them
together: its ports with their services, its worst grade, and its weak ciphers and
findings added up. Protocols are shown per endpoint: click the row to list its endpoints
beneath it (the first address in the screenshot is open), or the **+** in the table
heading to open every address. With "Group by IP" switched off, the list has one row per
endpoint. Columns sort in both views, and the bar above them filters by text, grade,
protocol or service (those lists offer only what the scan on screen contains),
high/critical findings, unencrypted ports, and missing post-quantum key exchange. The PDF
export keeps the filters; CSV and JSON always contain the whole scan.

![Results table](docs/screenshots/results.jpg)

**Endpoint details:** click an endpoint to see its findings, HTTP headers, the server
names tried, every cipher suite accepted for each protocol version, and the certificate
chain.

![Endpoint details](docs/screenshots/details.jpg)

![Cipher suites per protocol version](docs/screenshots/ciphers.jpg)

**PDF report:** built in pure JavaScript, without a browser (first page shown).

![PDF report, first page](docs/screenshots/pdf-report.jpg)

## Requirements

* Node.js 18 or newer (Fedora: `sudo dnf install nodejs`)

## Run

```bash
npm start                  # dashboard at http://127.0.0.1:8088/
HOST=0.0.0.0 PORT=9000 DASH_USER=admin DASH_PASS=secret npm start   # listen on the network, with basic auth
npm run scan -- mail.example.com:25 --service smtp                     # one-off CLI scan
npm run scan -- 10.0.0.5:623 --service ipmi                            # UDP services: ike, ipmi, snmp, quic, dtls, wireguard, sqlbrowser, l2tp, knx, sma, goodwe, jura, miio, midea, gree (or --udp)
npm run scan -- 10.0.0.7:80 --service hubitat                         # ask for one hub or device, whatever its page looks like
npm run scan -- 10.0.0.9:502 --industrial                              # Modbus (solar inverters: 1502; over TLS: 802), Siemens S7, OPC UA, BACnet: off by default
npm test                   # offline self-tests
```

To run it in a container, see [Docker](#docker).

The config and scan history are stored as JSON in `data/`. Set `DATA_DIR` to store them somewhere else.

## Docker

The image is built from `node:22-alpine` and adds no other packages. It runs as the
unprivileged `node` user and stores config and scan history in the `/data` volume. It works
the same with Podman (`podman build`, `podman run`).

Prebuilt images for linux/amd64 and linux/arm64 are published to the GitHub Container
Registry by the `Docker image` workflow (`.github/workflows/docker.yml`). Every push to
`main` updates `:latest`, and version tags such as `v1.2.3` publish `:1.2.3`, `:1.2` and
`:1`. Each tag also comes in a `-fonts` variant that includes the extra PDF fonts. The
workflow runs the self-tests inside the image before publishing it.

```bash
docker pull ghcr.io/pocketgeek/encryption-scanner:latest          # or :latest-fonts
docker run -d --name encryption-scanner -p 127.0.0.1:8088:8088 -v scanner-data:/data ghcr.io/pocketgeek/encryption-scanner:latest
```

In `docker-compose.yml`, set `image:` to `ghcr.io/pocketgeek/encryption-scanner:latest` and
remove the `build:` block to use the prebuilt image instead of building locally.

To build it yourself:

```bash
docker compose up -d --build        # dashboard at http://127.0.0.1:8088/
docker compose logs -f
docker compose down                 # scans and config stay in the scanner-data volume
```

`docker-compose.yml` uses **host networking** (Linux), so the scanner reaches the network
exactly as the host does. The dashboard listens on `HOST` (127.0.0.1 by default). To open it
to other machines, set `HOST: 0.0.0.0` and also set `DASH_USER` / `DASH_PASS`.

Without compose, or with bridge networking (Docker Desktop on macOS and Windows):

```bash
docker build -t encryption-scanner .
docker run -d --name encryption-scanner -p 127.0.0.1:8088:8088 \
  -v scanner-data:/data --restart unless-stopped encryption-scanner
docker run --rm encryption-scanner npm test            # self-tests inside the image
docker exec encryption-scanner npm run scan -- example.com:443
```

Inside the container the app listens on 0.0.0.0, so it prints a warning about missing
auth. Publishing the port on `127.0.0.1` as shown keeps the dashboard local to the host.

**Where results are stored:** scans and config are saved in `/data` inside the container.
The compose file keeps `/data` in the named volume `scanner-data`. Compose prefixes the
volume name with the project name, so `docker volume ls` shows something like
`encryption_scanner_scanner-data`, and `docker volume inspect` gives its location on disk:
`/var/lib/docker/volumes/<name>/_data` for Docker, or
`~/.local/share/containers/storage/volumes/<name>/_data` for rootless Podman. The volume
survives `docker compose down` and image rebuilds; `docker compose down -v` deletes it.
To keep the data in a plain folder instead, follow the comment in `docker-compose.yml` and
mount `./data:/data:Z`. Rootless Podman also needs `userns_mode: keep-id` so the container
can write to that folder. With Docker, make sure the folder is owned by UID 1000. Results
are also available from the dashboard's CSV, JSON and PDF exports.

Things that work differently in a container:

* **Hostnames on your LAN or VPN.** The container has no `resolvectl`, so it can't use each
  network's own DNS servers (split DNS). It uses the resolvers in its own
  `/etc/resolv.conf` and their search domains instead. If reverse lookups of private
  addresses come back empty, enter your LAN or VPN DNS servers under **Configuration → DNS
  servers**. If you list them together with a public resolver, leave **Ask all DNS servers** on
  (the default) so every server is asked. mDNS and NetBIOS names work in both host and bridge networking.
* **PDF fonts.** The image includes only the bundled DejaVu fonts, which cover Latin, Greek,
  Cyrillic, Arabic and Hebrew. For hostnames or certificate names in Indic scripts, Thai,
  Chinese, Japanese or Korean, build with the extra fonts (adds about 135 MB):
  `docker build --build-arg EXTRA_FONTS=true -t encryption-scanner .` (or set
  `EXTRA_FONTS: "true"` in `docker-compose.yml`).
* Scanning needs no extra capabilities or root: every probe uses ordinary TCP and UDP
  sockets.

## What it checks

| Area | Details |
|---|---|
| Discovery | TCP connect scan of every target × port, plus UDP probes that only count a port as open when the protocol answers (WireGuard never answers, so it is listed unless the port is closed). Targets can be CIDRs, ranges, single IPs, hostnames or IPv6 addresses, with optional ports per target (`host:22,80-90,161/udp,500/udp/ike`), a service hint for a protocol on an unusual port (`host:2525/smtp,8555/rtsp`) and an exclusion list. Excluded hosts are never connected to, however a scan reaches them: an excluded address is skipped even when a target name resolves to it, an excluded name also excludes every address it resolves to, and it is never sent as a server name. The Probe tab refuses excluded hosts as well. |
| Probe tab | Stand-alone TCP/UDP port scan of one host (common ports, 1–1024, all 65535 or custom). Identifies services by banner, TLS, HTTP and protocol handshakes. UDP ports get protocol-specific payloads (DNS, NTP, SNMP, IKE, IPMI, QUIC, DTLS, OpenVPN, SSDP, …) and are reported open, closed or open\|filtered. Selected ports can be written to the targets as `host:ports`. |
| TLS detection | Direct TLS, plus STARTTLS for SMTP, IMAP, POP3, FTP, LDAP, XMPP, NNTP, Sieve, PostgreSQL, MySQL, RDP, VMware's authentication daemon and Network UPS Tools. On unknown ports it detects STARTTLS services from their banner. Some servers refuse every handshake that doesn't name a site they serve (a fatal `unrecognized_name` alert), which hides them from a scan by address. Such an endpoint is retried with the address's reverse-DNS, mDNS or NetBIOS names as SNI and analysed under the first one the server accepts. If none is accepted it is reported as not analysed (grade `?`), not as lacking TLS. |
| Sites on one address | One address can serve several sites on a TLS port, told apart by the server name (SNI). So on every TLS port the scanner asks for the certificate under each name the address is known by (all of its reverse-DNS names, or its mDNS / NetBIOS name). For a host name target it also asks without a name, as a scan of the address itself would. Each answer that brings a certificate not seen yet is a different site: it gets a full analysis and is listed as an endpoint of its own, marked "found by server name" or "by address, no server name". Names that lead to a certificate already seen cost one handshake and add no endpoint. The details panel lists every name tried and what it led to. Target names and excluded names are left out. This covers TLS over TCP (direct and STARTTLS), not QUIC or DTLS. |
| Protocols | SSL 2.0 (its own wire format), SSL 3.0, and TLS 1.0, 1.1, 1.2 and 1.3. SSL 1.0 was never released and has no wire format, so nothing can test for it. |
| Cipher suites | About 370 IANA, legacy and vendor suites, plus all SSL 2.0 cipher kinds, enumerated per protocol. Each suite is rated insecure, weak, acceptable or strong, with the reasons. |
| Server preference | Whether the server enforces its own cipher order, and what that order is. |
| Key exchange | DH parameter size, ECDHE curve and RSA-export key size for each suite, and the supported groups and curves for TLS ≤1.2 and TLS 1.3 (TLS 1.3 groups are found through HelloRetryRequest). |
| Features | Secure renegotiation, TLS_FALLBACK_SCSV, TLS compression (CRIME), heartbeat extension, extended master secret, encrypt-then-MAC, session tickets, OCSP stapling, ALPN, and extension intolerance. |
| SSH | Banner and software version, SSH-1 support, and every key-exchange, host-key, cipher, MAC and compression algorithm, rated, in server order. Host keys with type, size and SHA256 fingerprint (one real key exchange per key type). Terrapin (CVE-2023-48795) and small group-exchange moduli. |
| RDP | Security negotiation: Standard RDP Security (RC4), TLS, CredSSP/NLA, early user auth and RDSTLS, and whether NLA is enforced. For legacy Standard RDP Security, the accepted encryption methods (40/56/128-bit RC4, FIPS), the encryption level, and the server key (catches the well-known 512-bit proprietary key). The full TLS analysis also runs over the RDP TLS upgrade. RDP is detected on non-standard ports too. |
| IPsec IKE (UDP) | IKEv2 IKE_SA_INIT enumeration of encryption, PRF, integrity and DH groups (follows COOKIE and INVALID_KE_PAYLOAD). IKEv1 Main Mode transform sets (encryption/hash/auth/group). IKEv1 Aggressive Mode with PSK (offline PSK cracking). Vendor IDs. UDP 500 and 4500 (NAT-T) are in the default UDP port list. |
| Virtualization | Proxmox VE (8006) and Proxmox Backup Server (8007) web UIs and APIs. VMware ESXi: the authentication daemon on 902 (plaintext banner, then TLS when it says "SSL Required"; flagged high if it doesn't), CIM over HTTPS (5989), and two unencrypted ports, CIM over plain HTTP (5988) and SLP (427, flagged as the ESXiArgs ransomware entry point). vCenter: appliance management (5480), legacy SSO (7444) and syslog over TLS (1514). VMware Horizon: Blast Extreme (22443 TCP, and UDP via DTLS) and PCoIP (4172). All are in the default port list. |
| NAS | The usual ports of Synology DSM, TrueNAS and Unraid, all in the default port list. **Web interfaces:** Synology DSM (5000 HTTP, 5001 HTTPS), WebDAV (5005, 5006) and Surveillance Station (9900, 9901); TrueNAS WebDAV (8081) and S3 API and console (9000, 9001). They get the HTTP checks or the full TLS analysis, like the web interfaces on 80 and 443. **Storage services, which have no encryption of their own:** the rsync daemon (873; also named from its greeting on any other port), NFS (2049) and rpcbind (111), iSCSI (3260) and AFP (548). Each is named only after it answers a harmless probe of its own protocol: the rsync version greeting (some daemons, Synology's among them, wait for the client's), an RPC NULL call (with the NFS versions, and the RPC programs rpcbind lists), the first step of an iSCSI discovery login (whether discovery works without CHAP), an AFP status request (flags cleartext-password and DHX logins). **UPS servers:** Network UPS Tools (3493; TLS is analysed when the server accepts STARTTLS, otherwise it is flagged) and apcupsd (3551). **Virtual machines:** libvirt over plain TCP (16509, critical when it asks for no authentication) and over TLS (16514), as Synology Virtual Machine Manager uses them, and the browser consoles of QEMU virtual machines, VNC over WebSocket (5700-5703, Unraid's 57xx range), which get the same analysis as VNC on 5900. **Synology Drive (6690), Hyper Backup Vault (6281) and Active Backup for Business (5510)** speak protocols of their own: they get the TLS analysis if the port answers a TLS handshake directly and the HTTP checks if it answers HTTP, otherwise they are listed as `unknown`. |
| IP cameras | The usual ports of IP cameras and video recorders (Hikvision, Dahua/Amcrest, Reolink, Axis, TP-Link Tapo, UniFi Protect, generic firmware), all in the default port list. **RTSP** (554, alternates 8554 and 10554, UniFi Protect 7447) is named once it answers an `OPTIONS` request. The scanner then asks for a stream description (`DESCRIBE`) at the root and at the usual stream paths of the common makes, without credentials: a stream that is described to anyone is critical, a Basic-only login is critical, and Basic offered next to Digest is high. Nothing is played and no login is tried. **RTSP over TLS** (322, UniFi Protect 7441) gets the full TLS analysis. **ONVIF**, the cameras' management interface, is asked for on every plain-HTTP port (80, 81, 8000, 8080, 8899, 2020 ...) at `/onvif/device_service`: reachable over plain HTTP is high, and a device that also returns its make, model and firmware without a login is flagged. ONVIF over HTTPS is not checked. **RTMP** (1935) is named from its handshake. **The Dahua private protocol** (DVRIP, 37777) is named when it answers a request for a login challenge, which also gives the device ID, or a version query, which older firmware answers without a login. Two private ports are shared with web servers, so they are asked only when no HTTP answers: **Dahua DHIP** (5000) and **Reolink** (9000, which has an encryption of its own instead of TLS). The XMEye/Sofia port (34567) of generic recorders is listed as `unknown` unless it answers TLS or HTTP. Camera web interfaces get the HTTP login checks or the TLS analysis like any other. |
| Corporate networks | Services of corporate networks, all in the default port list, each named only after it answers a harmless request of its own protocol. No username or password is sent and no stored data is read. **Critical when they take commands without a login:** Redis (6379) and Cassandra (9042). **High:** Kafka (9092), MQTT (1883) and Memcached (11211); without TLS they are high in any case, and so are AMQP (5672, with its version and logins) and ZooKeeper (2181). **Cisco Smart Install** (4786) is critical whenever it answers. **TACACS+** (49) is flagged, and high if it accepts logins that skip the shared secret. **Oracle** (1521), **SAP** (3200, 3299, 3300) and **Db2** (50000) are medium: they can encrypt inside their own protocol, which can't be seen without a login. The TLS ports of these protocols (5671, 6380, 8883, 9093, 9094, 9142, 2484) get the TLS analysis, as do the web consoles and APIs of WebLogic, GlassFish, Kibana, Splunk, Puppet, Vault, Veeam, WSUS, IIS Web Deploy, CouchDB, RabbitMQ and SAP. |
| Admin APIs | Asked on their usual ports, over HTTP and HTTPS, whether they answer without a login: **Docker** (2375, 2376), **Kubernetes kubelet** (10250, and the read-only 10255), **etcd** (2379; asks only for the number of keys), **Elasticsearch / OpenSearch** (9200) and **Consul** (8500, 8501). An open one is critical (the read-only kubelet port high). On another port, use a hint such as `12375/docker`. |
| Windows and Active Directory | **WinRM** (5985, 5986): the logins it accepts; Basic over HTTP is critical. **AD Certificate Services** web enrolment (`/certsrv/`), asked for on Microsoft web servers: over plain HTTP it is critical, as logins can be relayed to it (ESC8). **LDAPS channel binding** (636, 3269): whether a domain controller enforces it. The check needs up to two logins that are bound to fail. The user, `encryption-scanner-check`, does not exist, so no account is locked out, but **the failed logins appear in the domain controller's security log**. Only servers that identify themselves as Active Directory get them, and the check has its own switch. **SQL Server Browser** (1434/udp) lists a host's SQL Server instances; their ports, which are usually dynamic, are then analysed too, unless the target has its own port list. |
| Phone systems and VPN | **SIP** without TLS (5060, UDP and TCP), with the software that answers; SIP over TLS (5061) gets the TLS analysis. **NICE Uptivity** call recording: the ports in [NICE's port tables](https://help.incontact.com/WFO/20.1/prem/Content/NiceUptivity/ServerAndSite/EnvironmentalRequirements.htm) are in the default list. Those that answer TLS, HTTP, SIP or AMQP are analysed as such. The others speak private protocols, so they stay `unknown`, with a note of what usually has that port. **L2TP** (1701/udp) that accepts tunnels outside IPsec. |
| Home automation hubs | Whether they answer without a login, which is **critical**: whoever reaches the port controls the home, and often the machine the hub runs on. **Hubitat** (with Hub Login Security off, as it is until switched on), **openHAB**, **Domoticz**, **Zigbee2MQTT**, **Node-RED** (1880), **Homebridge** (8581), **Z-Wave JS UI** (8091), the **ESPHome** dashboard (6052), **go2rtc** (1984), **Frigate** (5000), **Homematic** (2001, 2010), a **Home Assistant** (8123) that nobody has set up yet, and the **Z-Wave JS** (3000) and **Matter** (5580) servers, which have no login at all. Home Assistant that lets the scanner's network in without a password is high. A hub with a password login over plain HTTP is critical, like any other such login. Each is asked on the ports given here, over HTTP and HTTPS; on any other port, only where the web page looks like one of them. On HTTPS, a hub whose start page redirects to its login is not named. A service hint such as `8088/hubitat` asks regardless. Only what is needed to tell is read, and tokens, locations and device names in the answers are not kept. |
| Smart home devices | Devices with a protocol of their own, each named only after it answers a request that reads its state. **ESPHome** (6053): encrypted with a key, or readable and open, which is high. **KNX** gateways (3671/udp): high unless they require KNX IP Secure; nothing is sent to the KNX bus. **Medium**, as anyone on the network can switch them: TP-Link **Kasa** with the old protocol (9999, also when it tells the location of the home), **Yeelight** (55443), **LIFX** (56700/udp), **WiZ** (38899/udp), **HEOS** players and receivers of Denon and Marantz (1255), and **Shelly**, **Tasmota** and **WLED** without a password. **Critical** is one of these that opens a garage door, gate or lock without a login: an ESPHome device that lists one (as those with ratgdo do), and a Shelly or Tasmota whose owner named it so, as these do not know what they switch. Only the list or the settings are read for that, and the names are not kept. **Encrypted in a way of their own:** **HomeKit** (51826, 21063-21065, or where a web server turns out to be one), newer **Kasa** and **Tapo** (found on 20002/udp) and **Tuya** (6668; protocol 3.4 and later cannot be confirmed). **Philips Hue** and deCONZ bridges are named. For installers' systems, **Lutron** (8083), **Crestron** (41794-41797) and **Control4** (5020, 5021), the ports are in the default list: those with TLS get the TLS analysis, the others stay `unknown` with a note. |
| Garage door openers | Asked what they are, never to open. **Chamberlain MyQ**: low when its status page shows the Wi-Fi name and serial number to anyone; the door is controlled through the cloud. **OpenGarage**: medium, as it tells anyone whether the door is open; critical over plain HTTP, as the key that opens the door is sent readable; high when the device itself reports a weak key. **iSmartGate** and **GogoGate**: critical if the API describes the doors without a login, or when the login page is on plain HTTP. They are found by their start page on any web port. Openers behind a hub, and the radio signal of the remote control, cannot be seen. |
| TVs and streaming boxes | **Android debugging** (ADB, 5555: Android and Google TV, Fire TV): critical when open without a key, else medium, unless it runs over TLS. The question stops before anything shows on the screen. **Medium**, as anyone on the network can control them: **Roku** (8060) unless limited, **Google Cast** (8008), **Sony** with Simple IP control (20060), and **Philips** (1925, 1926), **Panasonic** (55000), **Vizio** (7345, 9000) and **Samsung** (8001, 8002) without pairing or a token. Those with pairing are named. **LG** webOS (3000, 3001) always pairs, but is medium on 3000, where the key is sent readable. **Hisense** (36669) gets the MQTT checks. |
| Household appliances | **High**, as anyone can make them heat: **Smarter** kettles and coffee machines (2081), and Crock-Pots, coffee makers and heaters with **WeMo** (49153). **Medium**: other WeMo devices, **JURA** coffee machines (51515/udp: scrambled, not encrypted), air conditioners of **Gree** (7000/udp), **Daikin** (80) and **Midea** with the old protocol (6445/udp), all sold under many brands, **Venstar** thermostats without a login, and the **Bond Bridge**, whose token is sent readable. **Xiaomi** miIO devices (54321/udp: vacuums, purifiers, cookers) are encrypted, but high when they give their token to anyone. There is no check of their own for fridges, ovens and washers that are controlled through their maker's cloud (such as LG ThinQ, GE, Whirlpool and SmartThings), nor for **Miele**; an open web or TLS port on them gets the usual checks. |
| Solar and battery systems | The ports of their local interfaces, all in the default port list: **E3/DC** (5033), **sonnen** (7979, 8080), **APsystems** (8050, 8899), **Sungrow** (8082), **OpenEMS** and FENECON (8084, 8085), **KACO** and **Solplanet** (8484), **Hoymiles** (10081), **Solarman** loggers as in Deye and Sofar inverters (8899), **RCT Power** (8899) and the **evcc** energy manager (7070). Web interfaces and APIs get the HTTP checks or the TLS analysis. The private protocols of E3/DC, Hoymiles and the devices on 8899 stay `unknown`, with a note of what usually has the port. Two are checked over UDP, with the home automation option, by requests that only ask the device what it is: **SMA** Speedwire (9522/udp) is high when it answers without encryption, as the password of a login can then be read along; a device that only answers the discovery gets no grade, as it can be an encrypted one or a meter. **GoodWe** (8899/udp) is high, as its protocol has neither encryption nor a login. No login is tried, and serial numbers are not kept. Their **Modbus** ports (502, 1502, 6607) belong to the industrial option below, so they are only scanned with that on. |
| Industrial and building control | **Off by default**, as old controllers can fault on any scan: ask whoever runs them first. When switched on, **Modbus** (502, and 1502 and 6607 of solar inverters such as SolarEdge, Kostal and Huawei), **Modbus Security** (802, Modbus over TLS), **Siemens S7** (102), **OPC UA** (4840: security policies, modes and logins) and **BACnet** (47808/udp) are scanned on every target without a port list of its own. Each port gets only its own protocol's read-only requests, and never a TLS hello, except 802, whose protocol runs inside TLS: it gets the full TLS analysis, which takes dozens of short connections. There the scanner also connects without a client certificate, which the specification has the server refuse. A device that answers is critical, or high if it only answers with an error, as its rules for roles may still protect it. One that refuses is named by its port, as Modbus itself can't be seen then. On another port, use the hint `modbus-tls`. |
| Ports left alone | Nothing is sent to the raw printing ports 9100-9107, because printers print whatever arrives there, nor to the ports of industrial protocols while those are switched off (and never to those of protocols without a check, such as DNP3, EtherNet/IP and, on 1502/udp, the TriStation protocol of Triconex safety controllers). If one is listed and open, the result says so, without a grade. A service hint such as `9100/http` lifts this. It applies to the Probe tab as well. |
| DNS | Hostnames are re-resolved at the start of every scan, by a new resolver instance per lookup, sent directly to the upstream DNS servers so local caches (systemd-resolved, nscd) are bypassed. All A/AAAA records are scanned, every connection goes to the resolved IP, and SNI still uses the name. With systemd-resolved, each network's own DNS servers and domains are used automatically (split DNS): names under a VPN's domain go to the VPN's DNS server, short names get the networks' search domains, and reverse lookups ask every network's servers. DNS servers set in the config replace all of this. They are normally tried as one list, so the first server's "not found" is final. With **Ask all DNS servers** ticked (the default), every listed server is asked in parallel: forward lookups use the first server in list order that has an answer, and reverse lookups combine the names from every server that has one. That's useful when a public resolver and a LAN DNS server are listed together. `/etc/hosts` entries are honoured. Every address with results also gets a reverse (PTR) lookup, so endpoints show both the name and the IP: the IP under a host name, the PTR name under an IP (and under a host name whose PTR differs). Reverse names are in the details panel, CSV (`names`), PDF and Probe tab; turn them off with the Reverse DNS option. |
| SMB | SMB1 support, every SMB2/3 dialect, signing enabled vs required (NTLM relay), SMB 3.1.1 encryption ciphers (AES-128/256 CCM/GCM), signing algorithms, compression, and the anonymous NTLM challenge (domain and host names, OS version). Port 139 via NetBIOS; a machine that is briefly out of NetBIOS sessions is asked again, so a refused session is not mistaken for a missing dialect or cipher. |
| SQL Server | PRELOGIN encryption mode (off / optional / required / not supported), version and product, TDS 8.0 strict. The full TLS analysis runs inside the TDS packets. |
| Kerberos | Which encryption types the KDC accepts for the initial login (DES, RC4, AES-SHA1, AES-SHA2), AS-REP roasting exposure, realm and clock skew. |
| VNC | RFB version and every security type, including VeNCrypt subtypes (plaintext Plain, anonymous TLS, X509). The full TLS analysis runs through VeNCrypt or anonymous TLS. VNC over WebSocket, as the browser consoles of QEMU virtual machines use it, is found on ports 5700-5799 and analysed the same way. A server that refuses the scanner ("Too many security failures", RealVNC's lockout after repeated connections) is listed without a grade. |
| IPMI / BMC | IPMI 1.5 auth types (none, straight password, MD5), anonymous and null users, RMCP+ cipher suites 0–17 (cipher 0 = authentication bypass), and the RAKP hash disclosure. No usernames are tried. Asked on 623/udp and the secondary port 664/udp. The other ports of management controllers are in the default port list too: web interfaces on 80 and 443, the remote console and VNC of **Dell iDRAC** (5900, 5901), **HPE iLO** (17988, 17990), **Supermicro** (623, 3520), **Lenovo** (3900), **Cisco** CIMC (2068), boards with **AMI** firmware (555, 5120, 5122-5124, 5126, 5127, 7578, 7582), and **Intel AMT** and DASH (623, 664, 16992-16995). Those with TLS or HTTP are analysed as such. Private console and media protocols stay `unknown`, with a note of what usually has the port. |
| Media, printers and proxies | In the default port list: **Seerr** (5055), **Radarr** (7878), **Lidarr** (8686), **Sonarr** (8989), **Prowlarr** (9696), **Plex** (32400), **Google Cast** (8009), the **Android TV** remote control (6466, 6467), **Amazon Echo** (55442), **IPP** printers (631), **Bambu Lab** 3D printers (3002, 6000), **Fully Kiosk** (2323), **GoTTY** (8222) and **Puppet Enterprise** (4431, 8142, 8143, 8170). They get the HTTP checks or the TLS analysis. **SOCKS 5** proxies (1080) are asked which login they want: one that wants none is high. Nothing is requested through the proxy. |
| Less common web ports | About 70 alternate HTTP and HTTPS ports are in the default port list (82-85, 444, 1311, 3128, 4444, 7443, 8008, 8088, 8444, 8888, 9090, 10000, 18443 and others): those most often found open, and the defaults of well-known products. |
| SNMP | SNMPv3 engine discovery (engine ID, boots, uptime). Unencrypted SNMPv1/v2c is tested with a random community and with the community strings in the config (default `public, private`; add your own as a comma-separated list). A community that works is a finding (critical for the defaults), and the endpoint is flagged as cleartext SNMP. If no community works, v1/v2c is reported as inconclusive, since agents ignore wrong communities. |
| OpenVPN | Whether the control channel is protected by tls-auth / tls-crypt. If it isn't, the full TLS analysis runs inside the OpenVPN control channel, over TCP or UDP. |
| PPTP | Detection with vendor, host name and firmware; flagged because MS-CHAPv2/MPPE is broken. |
| DTLS / QUIC | DTLS 1.0/1.2 versions, cipher suites and certificate (AnyConnect, RDP-UDP, CoAP). QUIC version negotiation and the TLS 1.3 handshake inside QUIC: ciphers, groups, ALPN and certificate. A QUIC server that lists its versions but never answers a handshake gets the grade `?`: often a VPN or tunnel on the way has too small an MTU (QUIC needs packets of at least 1228 bytes over IPv4, 1248 over IPv6, at both ends), or a firewall filters QUIC. |
| WireGuard | Closed vs open\|filtered only. WireGuard never answers anyone without valid keys and has no cipher negotiation, so it can't be confirmed or rated from outside. |
| No encryption | Telnet, rlogin/rsh/rexec (rsh only when the server hangs up on the scanner at once, as rshd does, as syslog receivers share its port 514), FTP/SMTP/IMAP/POP3/LDAP/XMPP/NNTP/Sieve without STARTTLS, PostgreSQL/MySQL without SSL, Redis, MongoDB, the storage services listed under NAS (rsync, NFS, iSCSI, AFP), the video services listed under IP cameras (RTSP, RTMP, the Dahua and Reolink private protocols, ONVIF), those listed under Corporate networks, and plain HTTP that doesn't redirect to HTTPS, on any port that waits for the client to speak first, including ports that usually have TLS. For plain HTTP it follows redirects that stay on the same host over HTTP (3xx, meta refresh and simple script redirects on stub pages, up to 5), then looks for a login. **F (critical):** HTTP Basic authentication, or a password form that submits over HTTP, the same rating as telnet. **C (high):** Digest, NTLM or Negotiate challenges, a password form on an HTTP page that posts to HTTPS (the page can be altered in transit), or a likely script-built login page (by title or login script). HSTS on HTTPS sites. An open port where nothing is recognised is listed with the service `unknown` and no grade, not under the service its port number suggests. |
| Certificate | Chain, subject, issuer, SANs, validity, key type and size, signature algorithm, self-signed status and hostname match. The chain is validated against the system CA store, Node's bundled roots and any private CAs you add (missing intermediates, unknown roots, bad signatures). On TLS 1.3-only servers the certificate is read by decrypting the handshake. |
| Post-quantum | Dashboard summary of which endpoints offer hybrid post-quantum key exchange (TLS X25519MLKEM768 and friends, SSH mlkem768x25519 / sntrup761). The results table has a PQ column (N/A on unencrypted ports) and a filter for endpoints without it. |
| Changes | Each scan is compared with the previous completed scan of the same targets: changed certificates or SSH host keys, grade drops, new weaknesses, and endpoints that appeared or disappeared. An endpoint whose security could not be seen in either scan (a VNC lockout, a QUIC handshake without an answer) is not compared. |
| Findings / grade | DROWN, POODLE, BEAST, SWEET32, FREAK, Logjam, CRIME, RC4, NULL/anon/export ciphers, missing forward secrecy, weak DH, and certificate problems. Each endpoint gets a letter grade (A+ to F); certificate problems are reported separately from the grade. The grade is `?` when encryption was detected but too little could be read to rate it, and there is no grade for an open port where nothing was recognised or for a VNC server that refused the scanner. |

Not included: smart speakers, televisions and Matter devices themselves, anything that needs credentials (IKE Phase 2/ESP proposals, SNMPv3 auth/priv algorithms, per-share SMB encryption,
LDAP signing), RADIUS and syslog over UDP (neither answers a stranger), RDP CredSSP/NTLM details, and active vulnerability exploitation tests (Heartbleed memory
reads, ROBOT oracles, renegotiation DoS).

## Reports

The Results tab can export each scan as CSV, as JSON (everything, including full cipher lists), or as a PDF report
(**Save PDF**). The PDF honours the search and filters currently set in the dashboard. "Group by IP" only changes
the list on screen: every export lists each endpoint. The PDF contains the summary,
protocol and grade charts, a list of all findings with the number of endpoints each affects, the changes since the
previous scan, the endpoint table (each endpoint with its findings and their severity) and a section per endpoint
with its findings explained, weak algorithms, certificate and SSH host keys. Endpoints are grouped by host and
the hosts sorted by name, or by address when they have no name. The JSON export and
CSV are also available at `/api/scans/<id>.json` and `.csv`; the PDF is at `/api/scans/<id>.pdf`, which takes the
filters as `?q=&grade=&proto=&service=&issues=1&nontls=0&nopq=1` (`grade=__none` selects endpoints without a
grade, `proto=__none` those without encryption, and `nontls=0` hides unencrypted ports).

The PDF is written by the app itself (`src/pdf.js`, `src/ttf.js`, `src/shape.js`), with no browser or external tools.
Text uses the bundled DejaVu Sans fonts in `fonts/` (Latin, Greek, Cyrillic, Hebrew, Arabic and symbols; licence in
`fonts/DejaVu-LICENSE.txt`), embedded and subsetted to the characters used. Characters DejaVu lacks, such as Chinese,
Japanese, Korean, Thai or Indian scripts, are taken from TrueType fonts installed on the system (Droid Sans Fallback,
Nanum Gothic and others are tried first, then every `.ttf`/`.ttc` under the usual font folders, including
`~/.local/share/fonts`). Add more with the `PDF_FALLBACK_FONTS` environment variable (a `:`-separated list of font files).

Text is shaped with the fonts' own OpenType rules: right-to-left runs are reordered (numbers stay left-to-right,
brackets are mirrored), Arabic letters join and form lam-alef ligatures, Indic syllables get their vowel signs
reordered, reph, half forms and conjuncts, and accents and marks are positioned over their letters. Copying text out
of the PDF gives back the original characters. Fonts with PostScript (CFF) outlines, such as `.otf` files and the
variable Noto CJK collection, can't be embedded; a character found in no usable font prints as `?`. Khmer, Myanmar
and Tibetan are not reordered.

## Notes

* Analysing one endpoint fully takes roughly 30–200 handshakes. On large ranges, lower
  "hosts analysed in parallel" or add a delay between handshakes if IDS/IPS or rate
  limiting is a concern. Turning off "enumerate every cipher suite" switches to a quick
  check of protocol support only.
* An open port is analysed as soon as discovery finds it, so both progress bars advance
  at the same time, and the total of the analysis bar is marked "so far" until discovery
  is done. Up to "ports analysed in parallel per host" (default 4) ports of the same
  host are analysed at once; set it to 1 for devices that cope badly with several
  connections at a time.
* A saved configuration keeps its own port lists. When an update brings new default ports,
  they are added to the saved lists at the next start, and a notice in the dashboard names
  them and offers to undo it. Ports you removed stay out, and an empty list stays empty.
  The first scan after that covers other ports than the one before, so the two are not
  compared.
* **Reset to default ports** (Configuration) replaces both port lists and nothing else.
  **Reset to defaults** also replaces your targets and all other settings.
* Only scan networks you are authorised to test.

## License

MIT. Copyright (c) 2026 Curtis Edge. See [LICENSE](LICENSE).

The bundled DejaVu fonts in `fonts/` are under their own license
([fonts/DejaVu-LICENSE.txt](fonts/DejaVu-LICENSE.txt)).
