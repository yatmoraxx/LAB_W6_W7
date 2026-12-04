# Lab 6 (Week 7) — Scanning

**Name:** Muhammad Hayat Bin Abdullah
**Class / ID:** L01-B03_52215226009
**Course:** IKB21004 & IKB21403 — Vulnerability Analysis
**Task:** Lab 6 — Scanning (Lab A: Nmap · Lab B: Metasploit · Lab C: File Analysis)

> All activities were performed in a Kali Linux VM for educational purposes only.
> Lab A and Lab B scan a local HTTP server started on the same machine; Lab C
> analyses supplied lab files (packet captures, an Nmap output, a Nessus result).

---

# Lab A — Port Scanning with Nmap

**Goal:** Start a simple web server and discover it with Nmap using different scan types.

## Step 1 — Set up the lab folder and a test page

```bash
sudo apt update
mkdir lab && cd lab && mkdir http-server && cd http-server
echo "<html><body><h1>Welcome to the Nmap Lab</h1></body></html>" > index.html
```

This creates an `index.html` that the web server will serve.

![Lab A setup](A1_setup.png)

## Step 2 — Start a Python HTTP server on port 8000

```bash
python3 -m http.server 8000
```

Expected:
```
Serving HTTP on 0.0.0.0 port 8000 (http://0.0.0.0:8000/) ...
```

Leave this terminal running. The log lines that appear while scanning
(`GET / HTTP/1.1`, `nmaplowercheck...`) are Nmap probing the server — normal.
A one-off `ConnectionResetError` in the log is harmless (Nmap closing a probe).

![Lab A server running](A2_server_running.png)

## Step 3 — Scan the open port (3 scan types)

Open a **second terminal** and run:

```bash
nmap -p 8000 localhost          # basic port check
nmap -sV -p 8000 localhost      # service/version detection
nmap -sT -p 8000 localhost      # TCP connect scan
```

Expected results:

| Command | Result |
|---|---|
| `nmap -p 8000 localhost` | `8000/tcp open  http-alt` |
| `nmap -sV -p 8000 localhost` | `8000/tcp open  http    SimpleHTTPServer 0.6 (Python 3.14.8)` |
| `nmap -sT -p 8000 localhost` | `8000/tcp open  http-alt` |

- `-sV` identifies **what software** is behind the port (Python SimpleHTTPServer).
- `-sT` performs a full TCP three-way handshake (connect scan).

![Lab A nmap scans](A3_nmap_scans.png)

## Step 4 — Scan a range of ports

```bash
nmap -p 1-100 localhost
nmap -p 1-1000 localhost
```

Expected: all scanned ports report **closed** (port 8000 is outside the 1–1000
range, so it is not listed here). This shows the host has no other services
listening in the low port range.

```
All 1000 scanned ports on localhost (127.0.0.1) are in ignored states.
Not shown: 1000 closed tcp ports (conn-refused)
```

![Lab A range scans](A4_range_scans.png)

---

# Lab B — Port Scanning with Metasploit

**Goal:** Use Metasploit's auxiliary scanner modules to detect the same open
port (8000), and understand why a SYN scan behaves differently on loopback.

> Keep the `python3 -m http.server 8000` server from Lab A running.

## Step 1 — Launch Metasploit as root

```bash
sudo msfconsole
```

Root is required because raw-socket scanners (SYN) need the `CAP_NET_RAW`
capability. The prompt becomes `msf6 >`.

![Lab B — sudo msfconsole](B1_sudo_msfconsole.png)

## Step 2 — TCP connect scan (reliable on localhost)

```
use auxiliary/scanner/portscan/tcp
set RHOSTS 127.0.0.1
set PORTS 8000
set THREADS 20
run
```

Expected:
```
[+] 127.0.0.1:            - 127.0.0.1:8000 - TCP OPEN
[*] 127.0.0.1:            - Scanned 1 of 1 hosts (100% complete)
[*] Auxiliary module execution completed
```

The `[+] ... 8000 - TCP OPEN` line confirms Metasploit detected the open port.

![Lab B — TCP OPEN result](B2_tcp_open.png)

## Note — SYN scan vs TCP connect scan on loopback

The `auxiliary/scanner/portscan/syn` module uses raw packets (pcap). On the
loopback interface (`127.0.0.1`) the SYN-ACK is often not captured correctly,
so the SYN module can complete **without** reporting the port as open:

```
[*] Scanned 1 of 1 hosts (100% complete)
[*] Auxiliary module execution completed      <- no [+] TCP OPEN line
```

This is a known limitation of SYN scanning against loopback, **not** an error.
The **TCP connect** scanner (`portscan/tcp`) uses a full OS socket connection
(like `nmap -sT`) and therefore reliably detects open ports on localhost.

| Module | Technique | Result on 127.0.0.1:8000 |
|---|---|---|
| `portscan/syn` | Raw SYN packet (needs root) | Often misses (loopback limitation) |
| `portscan/tcp` | Full TCP connect | **TCP OPEN** ✅ |

---

# Lab C — File Analysis (Scanning Result)

> Analysis performed on supplied lab files (packet captures, an Nmap output,
> and a Nessus scan result) in Kali Linux.

## Question 1 — Analyse packet1.pcap and find the flag

**Tool:** Wireshark

**Steps:**
1. Open `packet1.pcap` in Wireshark.
2. Apply display filter: `icmp` → 41 ICMP (ping) packets.
3. All packets carry the same ping payload except one. Use **Edit → Find Packet → String → Packet bytes**, search `U1VD`.
4. The matching ICMP packet's **Data** field contains a Base64 string:
   ```
   U1VDVEYyMDIze2FpX2lzX2Nvb2x9
   ```
5. Decode the Base64 in a terminal:
   ```bash
   echo 'U1VDVEYyMDIze2FpX2lzX2Nvb2x9' | base64 -d
   ```

**Flag:**
```
SUCTF2023{ai_is_cool}
```

![Q1 - ICMP base64 flag + decode](01_q1_packet1_flag.png)

---

## Question 2 — Analyse packet2.pcap and find the flag

**Tool:** Wireshark

**Steps:**
1. Open `packet2.pcap` in Wireshark.
2. Apply display filter: `ftp`. An **anonymous FTP** session is seen downloading a file:
   ```
   USER anonymous
   RETR global_thermonuclear_war.gamerules.txt
   227 Entering Passive Mode (171,64,20,62,147,65)   -> data port 147*256+65 = 37697
   ```
3. To read the transferred file content, filter the data connection:
   ```
   tcp.port == 37697
   ```
   then right-click → **Follow → TCP Stream**.
4. The exfiltrated file content is a URL:
   ```
   https://tinyurl.com/yr5zprz4
   ```

**Finding:** A file (`global_thermonuclear_war.gamerules.txt`) was exfiltrated over anonymous FTP; its content is the link above, which leads to the final flag.

![Q2 - FTP data stream reveals URL](02_q2_ftp_stream.png)

---

## Question 3 — Interpret an Nmap Output

```
PORT     STATE SERVICE     VERSION
21/tcp   open  ftp         vsftpd 2.3.4
22/tcp   open  ssh         OpenSSH 5.3p1
80/tcp   open  http        Apache 2.2.8
139/tcp  open  netbios-ssn
445/tcp  open  microsoft-ds Windows 7 Professional 7601 Service Pack 1
```

**1. What can an attacker do with each port?**

| Port | Service | Attacker action |
|---|---|---|
| 21 | FTP (vsftpd 2.3.4) | Anonymous login, brute-force, file access, **backdoor RCE** |
| 22 | SSH (OpenSSH 5.3p1) | Credential brute-force, username enumeration |
| 80 | HTTP (Apache 2.2.8) | Web attacks, directory enumeration, exploit old Apache |
| 139/445 | SMB (Windows 7 SP1) | Share enumeration, null sessions, **EternalBlue** |

**2. Likely vulnerabilities based on version:**
- **vsftpd 2.3.4** → backdoor command execution — **CVE-2011-2523** (instant root)
- **Apache 2.2.8** → outdated, multiple CVEs
- **OpenSSH 5.3p1** → username enumeration / dated
- **Windows 7 SP1 SMB** → **EternalBlue — MS17-010 (CVE-2017-0144)**

**3. Highest risk and why:**
**vsftpd 2.3.4 (port 21)** — its backdoor gives an **unauthenticated root shell** and is trivial to trigger (CVSS ~10). *(SMB EternalBlue on 445 is also critical → SYSTEM.)*

**4. Attack path:**
Exploit the vsftpd 2.3.4 backdoor → direct **root** shell; OR exploit EternalBlue on port 445 → **SYSTEM** on the Windows host → data theft / lateral movement.

**5. Remediation:**
Patch/upgrade all services (vsftpd, Apache, OpenSSH, apply MS17-010), disable anonymous FTP, disable unused services (SMB/NetBIOS), apply firewall rules and hardened configurations.

---

## Question 4 — Identify the OS (OS Fingerprinting via TTL)

Each OS has a default TTL value, so the TTL in a ping/ICMP reply reveals the OS family.

| Image | Observed TTL | Operating System |
|---|---|---|
| Image 1 | `ttl=64` | **Linux / Unix** |
| Image 2 | `Time to live: 255` | **Network device (router/switch) / Unix (e.g. Solaris, Cisco)** |
| Image 3 | `ttl=128` | **Windows** |

*Note:* TTL decreases by 1 per hop, so 64 / 128 / 255 are the original (default) values.

---

## Question 5 — Analyse the Nessus file (Ghostcat)

**Tool:** Nessus result file (`Network_Scan.nessus`) analysed in Kali.

The critical finding **"Apache Tomcat AJP Connector Request Injection (Ghostcat)"** (pluginID 134862) was located:

```bash
grep -i "ghostcat" Network_Scan.nessus
grep -A50 '134862' Network_Scan.nessus | grep -iE "cvss3_base_score|cvss_base_score|exploit_available"
```

**Answers:**

| # | Question | Answer |
|---|---|---|
| 1 | Affected port | **8009** |
| 2 | Affected protocol | **AJP (ajp13) over TCP** |
| 3 | CVSS score | **9.8** (CVSSv3) — Critical *(CVSSv2: 7.5)* |
| 4 | Exploit available? | **Yes** — `exploit_available=true`; Metasploit module + Exploit-DB PoCs |
| 5 | CVE | **CVE-2020-1938** (also CVE-2020-1745) |

![Q5 - Ghostcat finding in Nessus](03_q5_ghostcat.png)

![Q5 - CVSS 9.8 and exploit available](04_q5_cvss_exploit.png)

---

# Overall Summary

| Lab | Activity | Key result |
|---|---|---|
| A | Nmap scanning | Port **8000/tcp open** — SimpleHTTPServer 0.6 (Python); `-sV` and `-sT` confirm |
| B | Metasploit scanning | `portscan/tcp` → **127.0.0.1:8000 TCP OPEN**; SYN misses on loopback |
| C — Q1 | ICMP pcap | Flag `SUCTF2023{ai_is_cool}` (Base64 in ICMP packet) |
| C — Q2 | FTP pcap | Anonymous FTP exfiltration → `https://tinyurl.com/yr5zprz4` |
| C — Q3 | Nmap output | Highest risk: vsftpd 2.3.4 backdoor (CVE-2011-2523); SMB EternalBlue (MS17-010) |
| C — Q4 | TTL fingerprint | 64 = Linux, 255 = network device, 128 = Windows |
| C — Q5 | Nessus (Ghostcat) | Port 8009, AJP/TCP, CVSS 9.8, exploit available, CVE-2020-1938 |
