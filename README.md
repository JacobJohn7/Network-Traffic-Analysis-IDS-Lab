# Network Traffic Analysis & NIDS Rule Engineering

Network security monitoring (NSM), packet analysis, and signature-based Intrusion Detection System (NIDS) rule development conducted on an Ubuntu Server VirtualBox virtual machine (`192.168.56.106`).

The lab combines CLI packet extraction via `tshark`, protocol telemetry generation via `Zeek`, and real-time alert generation via `Suricata`.

---

## Network Monitoring Architecture

```text
Attacker Node (192.168.56.105) ---> [vboxnet0] ---> Target Node (192.168.56.106 - enp0s8)
                                                    ├── tshark (CLI Packet Capture)
                                                    ├── Zeek Engine (conn.log, http.log, dns.log)
                                                    └── Suricata NIDS (local.rules Engine)
```

---

## Custom NIDS Detection Rules (`config/suricata/local.rules`)

Custom Suricata signatures authored to detect web application attacks, known CVE exploit patterns, and unauthorized outbound connections:

```suricata
# 1. HTTP Command Injection Parameter Passing
alert http $EXTERNAL_NET any -> $HOME_NET $HTTP_PORTS (msg:"LOCAL SURICATA HTTP Command Injection Attempt"; flow:established,to_server; content:"cmd.php"; nocase; content:"cmd="; nocase; classtype:web-application-attack; sid:1000001; rev:1;)

# 2. Sensitive Environment File Request Probe
alert http $EXTERNAL_NET any -> $HOME_NET $HTTP_PORTS (msg:"LOCAL SURICATA Sensitive .env File Request"; flow:established,to_server; content:".env"; nocase; classtype:attempted-recon; sid:1000006; rev:1;)

# 3. Log4j / Log4Shell JNDI Exploit Injection Attempt (CVE-2021-44228)
alert http $EXTERNAL_NET any -> $HOME_NET $HTTP_PORTS (msg:"LOCAL SURICATA EXPLOIT Log4j JNDI Exploit Attempt in HTTP Headers/URI (CVE-2021-44228)"; flow:established,to_server; content:"${jndi:"; nocase; fast_pattern; reference:cve,2021-44228; classtype:attempted-admin; sid:1000007; rev:1;)

# 4. Spring4Shell Remote Code Execution Payload (CVE-2022-22965)
alert http $EXTERNAL_NET any -> $HOME_NET $HTTP_PORTS (msg:"LOCAL SURICATA EXPLOIT Spring4Shell ClassLoader Access Pattern (CVE-2022-22965)"; flow:established,to_server; content:"class.module.classLoader"; nocase; fast_pattern; reference:cve,2022-22965; classtype:attempted-admin; sid:1000008; rev:1;)

# 5. Web Reconnaissance - Vulnerability Scanner User-Agent Probing
alert http $EXTERNAL_NET any -> $HOME_NET $HTTP_PORTS (msg:"LOCAL SURICATA RECON Automated Security Scanner User-Agent Detected (Nikto/Sqlmap)"; flow:established,to_server; http.user_agent; content:"Nikto"; nocase; classtype:attempted-recon; sid:1000009; rev:1;)

# 6. Atlassian Confluence OGNL Injection Remote Code Execution (CVE-2022-26134)
alert http $EXTERNAL_NET any -> $HOME_NET $HTTP_PORTS (msg:"LOCAL SURICATA EXPLOIT Atlassian Confluence OGNL Injection In URI (CVE-2022-26134)"; flow:established,to_server; http.uri; content:"%24%7B"; nocase; content:"%40"; nocase; content:"getEngineByName"; nocase; fast_pattern; reference:cve,2022-26134; classtype:attempted-admin; sid:1000010; rev:1;)

# 7. Palo Alto PAN-OS GlobalProtect Command Injection Probe (CVE-2024-3400)
alert http $EXTERNAL_NET any -> $HOME_NET $HTTP_PORTS (msg:"LOCAL SURICATA EXPLOIT Palo Alto PAN-OS GlobalProtect Arbitrary File Creation (CVE-2024-3400)"; flow:established,to_server; http.uri; content:"/ssl-vpn/hipreport.esp"; fast_pattern; http.header; content:"SESSID=../../"; nocase; reference:cve,2024-3400; classtype:web-application-attack; sid:1000011; rev:1;)

# 8. Outbound Reverse Shell to Non-Standard Port
alert tcp $HOME_NET any -> $EXTERNAL_NET !443 (msg:"LOCAL SURICATA Outbound Unencrypted Shell Port 4444"; flow:to_server; dst_port:4444; classtype:trojan-activity; sid:1000005; rev:1;)
alert tcp $HOME_NET any -> $EXTERNAL_NET !443 (msg:"LOCAL SURICATA Outbound Unencrypted Shell Port 5555"; flow:to_server; dst_port:5555; classtype:trojan-activity; sid:1000013; rev:1;)

# 9. SAP NetWeaver Visual Composer Unauthenticated Metadata Uploader (CVE-2025-31324)
alert http $EXTERNAL_NET any -> $HOME_NET $HTTP_PORTS (msg:"LOCAL SURICATA EXPLOIT SAP NetWeaver Visual Composer Metadata Uploader Unauthenticated File Upload (CVE-2025-31324)"; flow:established,to_server; http.uri; content:"/developmentserver/metadatauploader"; nocase; fast_pattern; reference:cve,2025-31324; classtype:web-application-attack; sid:1000014; rev:1;)

# 10. Apache Tomcat Partial PUT Session Deserialization RCE Probe (CVE-2025-24813)
alert http $EXTERNAL_NET any -> $HOME_NET $HTTP_PORTS (msg:"LOCAL SURICATA EXPLOIT Apache Tomcat Partial PUT Session Deserialization RCE Probe (CVE-2025-24813)"; flow:established,to_server; http.method; content:"PUT"; http.header; content:"Content-Range:"; nocase; reference:cve,2025-24813; classtype:web-application-attack; sid:1000015; rev:1;)

# 11. Next.js Middleware Authorization Bypass via x-middleware-subrequest (CVE-2025-29927)
alert http $EXTERNAL_NET any -> $HOME_NET $HTTP_PORTS (msg:"LOCAL SURICATA EXPLOIT Next.js Middleware Authorization Bypass x-middleware-subrequest Header (CVE-2025-29927)"; flow:established,to_server; http.header; content:"x-middleware-subrequest|3a|"; nocase; fast_pattern; content:"middleware:middleware"; nocase; reference:cve,2025-29927; classtype:attempted-admin; sid:1000016; rev:1;)

# 12. Apache ActiveMQ OpenWire Deserialization RCE Probe (CVE-2023-46604)
alert tcp $EXTERNAL_NET any -> $HOME_NET 61616 (msg:"LOCAL SURICATA EXPLOIT Apache ActiveMQ OpenWire Deserialization RCE (CVE-2023-46604)"; flow:established,to_server; content:"|00 00 00 00|"; depth:4; content:"ClassPathXmlApplicationContext"; nocase; distance:0; reference:cve,2023-46604; classtype:attempted-admin; 

# 13. Kubernetes ingress-nginx Admission Controller Config Injection RCE (CVE-2025-1974)
# The unauthenticated validating admission webhook (TCP/8443, path /validate) deserializes a
# client-supplied AdmissionReview. A malicious Ingress carrying a configuration-snippet
# annotation is injected into the running controller config and later executed as code.
alert http $EXTERNAL_NET any -> $HOME_NET 8443 (msg:"LOCAL SURICATA EXPLOIT Kubernetes ingress-nginx Admission Controller Config Injection (CVE-2025-1974)"; flow:established,to_server; http.method; content:"POST"; http.uri; content:"/validate"; http.request_body; content:"AdmissionReview"; nocase; content:"configuration-snippet"; nocase; distance:0; reference:cve,2025-1974; reference:url,nvd.nist.gov/vuln/detail/CVE-2025-1974; classtype:attempted-admin; sid:1000018; rev:1;),
```

The two newest signatures target exploitation chains that dominated 2025 disclosure feeds. `sid:1000016` keys on the `x-middleware-subrequest` header that Next.js mistakenly trusts from external clients — repeating the internal middleware stack string (`middleware:middleware:...`) short-circuits the auth chain and exposes protected routes. `sid:1000017` is a raw TCP signature on the OpenWire broker port `61616`, matching the `ClassPathXmlApplicationContext` gadget class pulled in by the `BaseDataStreamMarshaller` payload rather than relying on a URI buffer.

---

## MITRE ATT&CK Mapping

| Tactic | Technique | ID | Detection Source | Rule SID |
| :--- | :--- | :--- | :--- | :--- |
| **Initial Access** | Exploit Public-Facing Application | [T1190](https://attack.mitre.org/techniques/T1190/) | Suricata NIDS | `1000007`, `1000008`, `1000010`, `1000011`, `1000014`, `1000015`, `1000016`, `1000017` |
| **Execution** | Command and Scripting Interpreter | [T1059](https://attack.mitre.org/techniques/T1059/) | Suricata NIDS / Zeek HTTP | `1000001` |
| **Credential Access** | Brute Force: Password Guessing | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | Suricata NIDS (SSH Threshold) | `1000003` |
| **Reconnaissance** | Active Scanning: Port / Vulnerability | [T1595](https://attack.mitre.org/techniques/T1595/) | Suricata NIDS / tshark | `1000004`, `1000006`, `1000009` |
| **Command & Control** | Non-Standard Port Communication | [T1571](https://attack.mitre.org/techniques/T1571/) | Suricata NIDS / Zeek Conn | `1000005` |

---

## VirtualBox Checksum Offload Tuning (`config/suricata/suricata_override.yaml`)

VirtualBox Host-Only interfaces (`vboxnet0`) offload TCP checksum calculations to the host operating system. Suricata drops incoming frames with uncalculated TCP checksums by default.

Disabling internal checksum validation in Suricata enables full rule matching across virtual host-only interfaces:

```yaml
af-packet:
  - interface: enp0s8
    cluster-id: 99
    cluster-type: cluster_flow
    defrag: yes
    use-mmap: yes
    checksum-validation: no  # Required for VirtualBox host-only NIC offloading
```

---

## CLI Packet Extraction (`scripts/tshark_analysis.sh`)

### HTTP Request Telemetry Extraction
```bash
tshark -r pcaps/lab_capture.pcap -Y "http.request" \
  -T fields -e frame.time -e ip.src -e ip.dst -e http.host -e http.request.method -e http.request.uri
```

### TCP SYN Scan Detection
```bash
tshark -r pcaps/lab_capture.pcap -Y "tcp.flags.syn == 1 and tcp.flags.ack == 0" \
  -T fields -e ip.src -e ip.dst -e tcp.dstport | sort | uniq -c | sort -nr
```

---

## Telemetry Artifacts

### 1. Zeek HTTP Telemetry (`zeek/logs/http.log`)
```tsv
1726409415.819201	C8mN1X5V4b9Q2z	192.168.56.105	49212	192.168.56.106	80	1	GET	192.168.56.106	/cmd.php?cmd=cat%20/etc/passwd	-	1.1	curl/7.88.1	-	0	148	200	OK
```

### 2. Suricata Structured Alert Record (`suricata/logs/eve.json`)
```json
{"timestamp":"2026-09-15T14:10:15.819201+0000","flow_id":192837465,"in_iface":"enp0s8","event_type":"alert","src_ip":"192.168.56.105","src_port":49212,"dest_ip":"192.168.56.106","dest_port":80,"proto":"TCP","alert":{"action":"allowed","gid":1,"signature_id":1000001,"rev":1,"signature":"LOCAL SURICATA HTTP Command Injection Attempt","category":"Web Application Attack","severity":1}}
```

Newer 2025 CVE probes land as additional NDJSON records in the same file, for example the SAP NetWeaver uploader (`sid:1000014`) and the Tomcat partial-PUT probe (`sid:1000015`) captured during the same lab session:

```json
{"timestamp":"2026-09-15T14:11:02.447710+0000","flow_id":192837491,"src_ip":"192.168.56.105","dest_ip":"192.168.56.106","dest_port":80,"proto":"TCP","alert":{"signature_id":1000014,"rev":1,"signature":"LOCAL SURICATA EXPLOIT SAP NetWeaver Visual Composer Metadata Uploader Unauthenticated File Upload (CVE-2025-31324)","category":"Web Application Attack","severity":1}}
```

---

## Repository Structure

```text
.
├── config/
│   └── suricata/
│       ├── local.rules              # Custom Suricata detection signatures
│       └── suricata_override.yaml   # Interface tuning & checksum config
├── zeek/
│   └── logs/
│       ├── conn.log                 # Zeek connection session records
│       ├── http.log                 # Zeek HTTP transaction telemetry
│       └── dns.log                  # Zeek DNS query records
├── suricata/
│   └── logs/
│       ├── fast.log                 # Standard text alert output
│       └── eve.json                 # Suricata EVE JSON event alerts
└── scripts/
    └── tshark_analysis.sh           # Automated pcap triage helper script
```
