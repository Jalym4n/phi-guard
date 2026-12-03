# phi-guard Sentry: network-wide control of AI sites and APIs

phi-guard Sentry decides, for **every device on a network**, which AI services it can reach: computers,
phones, tablets, printers with "smart" features, anything that joins the Wi-Fi or plugs into the wall. It
works at the network's DNS layer, so nothing is installed on the devices themselves.

It is designed to support privacy practices in clinics and hospitals. It does not make an organisation
compliant with PHIPA, HIPAA or any other law on its own.

![Overview](screenshots/sentry-overview.png)

| | |
|---|---|
| ![Policy](screenshots/sentry-policy.png) | ![Staff page on a phone](screenshots/sentry-portal-phone.png) |

---

## 1. What it does, in plain words

Every device asks a "phone book" (DNS) for the address of a website before it connects to it. When the
clinic's devices are told to use the sentry as their phone book, the sentry can answer:

* **Block:** "That address doesn't exist here." ChatGPT, Claude, Gemini and the others simply don't open,
  and apps that call AI services in the background (the "APIs") fail too.
* **Watch:** the lookup goes through normally, but it is recorded so the privacy officer can see which
  AI tools are being used and by how many devices.
* **Allow:** normal service, still recorded, for approved uses (for example the clinic's own AI workstation).

Everything else (email, the EMR, Microsoft 365, banking, government sites) is passed through untouched and
**not recorded**. The sentry only keeps a record of AI lookups.

Staff who hit a block can open a plain information page from any device, see why, see which AI tools *are*
approved, and ask for access with a short form.

### What it blocks out of the box

154 entries in 8 categories, each covering every address under it (`chatgpt.com` also covers
`ab.chatgpt.com`), reviewed 2026-12-03:

| Category | Default | Examples |
|---|---|---|
| AI chat assistants | Block | ChatGPT, Claude, Gemini, Copilot, Perplexity, Meta AI, Grok, DeepSeek, "chat with your PDF" sites |
| AI model APIs | Block | OpenAI, Anthropic, Gemini and Vertex AI, Azure OpenAI, AWS Bedrock (all regions), Mistral, Groq, OpenRouter |
| AI coding assistants | Block | GitHub Copilot, Cursor, Windsurf, Tabnine, Replit, Bolt, Lovable, v0 |
| AI note-takers and transcription | Block | Otter, Fireflies, Fathom, Read.ai, tl;dv, AssemblyAI, Deepgram |
| AI image, voice and video | Block | Midjourney, ElevenLabs, Runway, Suno, HeyGen, Sora |
| AI writing helpers | **Watch** | Grammarly, QuillBot, Jasper, Wordtune |
| Multi-model sites and AI browser extensions | Block | Poe, Hugging Face, TypingMind, Monica, Sider, Merlin |
| Ways around the sentry | Block | Public encrypted-DNS services, Firefox's DNS-over-HTTPS switch, iCloud Private Relay |

Writing helpers default to Watch because many offices rely on them for spelling; switch them to Block once
you know who uses them.

---

## 2. How it works

```
 Phone / laptop / tablet on the clinic Wi-Fi
        |  "where is chatgpt.com?"   (DHCP told every device to ask the sentry)
        v
 +--------------------- phi-guard Sentry ----------------------+
 | 1. Is this device on our network?  If not: refuse.           |
 |    (never an "open resolver" for the internet)                |
 | 2. Which group is it in?  (AI workstation, staff, guest...)   |
 | 3. Group rules -> global allow/block lists -> AI categories   |
 |    Most specific rule wins: api.openai.com beats openai.com   |
 | 4a. Block:  answer 0.0.0.0 locally, nothing leaves the site   |
 | 4b. Allow / not AI: ask the internet DNS (encrypted, DoT),    |
 |     cache the answer, and check any alias (CNAME) it returns  |
 |     against the AI lists too                                  |
 | 5. AI lookups only -> tamper-evident log (one file per day)   |
 +---------------------------------------------------------------+
        |                                   |
        v                                   v
 Admin console (HTTPS, password)     Staff information page (http://sentry:8080)
```

**The router's firewall closes the side doors.** A device could ignore the clinic's DNS and ask Google's
DNS directly, or use encrypted DNS built into a browser. The sentry generates firewall rules that only let
the sentry itself send DNS to the internet, and that block the best-known encrypted-DNS servers. Without
these rules a determined user can get around DNS filtering; with them, it takes a VPN (see Limitations).

---

## 3. Two ways to deploy

### A. Small clinic: the sentry answers all DNS

Best for a clinic with one router and up to a few hundred devices.

1. **A small always-on computer** on the network: a mini PC, a Raspberry Pi 4/5, a spare desktop, or a
   virtual machine. 1 CPU core and 512 MB of memory are plenty. Give it a **fixed address** with a DHCP
   reservation on the router (the examples use `10.0.0.2`).
2. **Install and start** the sentry (section 4).
3. **Sign in** at `https://10.0.0.2:8443` with the password printed on first start.
4. **Start in Monitor only** (Policy > Mode). Nothing is blocked yet, but every AI lookup is recorded.
5. **Point DHCP at the sentry.** In the router, set the DHCP DNS server to `10.0.0.2` **only**. Do not add
   a public DNS server as a "backup": devices use backups at random and would skip the policy. For
   redundancy, run a second sentry and list both.
6. **Close the side doors.** Console > Deploy > Firewall rules: choose your router (nftables, iptables,
   MikroTik, OPNsense/pfSense, UniFi), enter the sentry's address and your networks, and apply the result
   **outside clinic hours, after reading it**.
7. **After a week**, look at Activity with the privacy officer, tell staff what will change and which
   tools are approved, then switch to **Enforce**.

### B. Hospital or larger site: load the policy into what you already run

Large sites already run DNS (Windows Server, Infoblox, BIND) and next-generation firewalls. Keep them, and
load the sentry's policy into them:

| You run | Use | How |
|---|---|---|
| BIND, Infoblox, PowerDNS Recursor, Knot | `rpz` | Response Policy Zone; the file header has the BIND lines |
| Windows Server DNS | `windows-dns` | PowerShell query-resolution policies; review, then run elevated |
| Unbound, pfSense / OPNsense resolver | `unbound` | `include:` the file |
| dnsmasq, many routers | `dnsmasq` | drop into `/etc/dnsmasq.d/` |
| AdGuard Home, Pi-hole v6, Technitium | `adblock` | custom filter list |
| Pi-hole regex | `regex` | regex block list |
| Palo Alto (EDL), Fortinet, Sophos, Check Point | `domains` | point the firewall's external list at the **feed address** |

Download them from Console > Deploy, or with the command line
(`phi-guard-sentry export rpz --out phi-guard-ai.rpz`). Firewalls can **pull** the list on a schedule from
the secret feed address shown in the console (`https://sentry:8443/feeds/<token>/domains`), so a policy
change reaches every firewall without anyone copying files. "Make a new feed address" invalidates the old one.

Each export is built from the default policy. Per-network group exceptions don't translate into most of
these formats (each file says so in its header); recreate them with the target system's own features,
such as client-subnet policies on Windows DNS or RPZ client-IP triggers on BIND.

A hospital can also run the sentry itself for one department or a pilot ward (model A on one VLAN).

---

## 4. Install

### With Docker (recommended)

```bash
git clone https://github.com/Jalym4n/phi-guard.git && cd phi-guard
```

Edit `deploy/sentry/docker-compose.yml` and set `SENTRY_HOSTS` to the machine's fixed address (and a name, if
you have one), then:

```bash
docker compose -f deploy/sentry/docker-compose.yml up -d --build
```

```bash
docker compose -f deploy/sentry/docker-compose.yml logs sentry
```

The log shows the admin password on first start only. The container runs as an unprivileged user with a
read-only file system and every Linux capability dropped except opening port 53. It uses host networking so
the sentry sees each device's real address (needed for groups and the log).

On Ubuntu, port 53 is usually taken by `systemd-resolved`. Free it by setting `DNSStubListener=no` in
`/etc/systemd/resolved.conf`, then `sudo systemctl restart systemd-resolved`.

### On a small Linux box (Debian, Ubuntu, Raspberry Pi OS) with systemd

```bash
sudo useradd --system --home /var/lib/phi-guard-sentry phiguard-sentry
```

```bash
sudo python3 -m venv /opt/phi-guard-sentry
```

```bash
sudo /opt/phi-guard-sentry/bin/pip install "phi-guard[sentry] @ git+https://github.com/Jalym4n/phi-guard.git"
```

```bash
sudo /opt/phi-guard-sentry/bin/phi-guard-sentry --config /etc/phi-guard-sentry/sentry.json init --dir /var/lib/phi-guard-sentry --host 10.0.0.2 --organisation "Lakeview Family Health"
```

```bash
sudo chown -R phiguard-sentry: /var/lib/phi-guard-sentry
```

```bash
sudo cp deploy/sentry/phi-guard-sentry.service /etc/systemd/system/ && sudo systemctl enable --now phi-guard-sentry
```

The unit runs as `phiguard-sentry`, gets only the "open port 53" capability, and uses systemd's sandboxing
(read-only system, no home directories, private /tmp). `sudo systemctl reload phi-guard-sentry` re-reads
the policy file.

### Configuration files

* `/etc/phi-guard-sentry/sentry.json`: where to listen and where to forward. **Not** editable from the
  console, on purpose: changing what the sentry listens on or where it sends lookups needs access to the
  machine.
  * `upstreams` default to Quad9 over DNS-over-TLS (`tls://9.9.9.9#dns.quad9.net`), so the internet
    provider cannot read the clinic's lookups. Use your ISP's or your own resolver if you prefer.
  * `allowed_clients` defaults to private address ranges; anything else is refused.
  * `admin_listen` defaults to `0.0.0.0:8443` with a self-signed certificate. Replace
    `tls/admin.crt` and `tls/admin.key` with a certificate from your internal CA to remove the browser
    warning. The sentry refuses to serve the console over plain HTTP on the network.
* `/var/lib/phi-guard-sentry/policy.json`: what to block, edited from the console.

---

## 5. Phones and tablets

| Situation | Covered? | Notes |
|---|---|---|
| On the clinic Wi-Fi | **Yes** | DHCP hands every phone the sentry. Nothing to install. |
| iPhone / Mac with iCloud Private Relay | **Yes** | The sentry answers Apple's documented signal so Private Relay turns off on this network; the device shows a notice. |
| Android "Private DNS: Automatic" | **Yes** | Falls back to the sentry once the firewall blocks port 853. |
| Android "Private DNS" set to a provider (e.g. dns.google) | Partly | That provider's name is blocked, so the phone loses internet on this Wi-Fi until it is set back to Automatic. Expected; tell staff. |
| Browser "secure DNS" (Chrome, Edge, Firefox) | **Yes** | Firefox obeys the canary name; well-known DoH servers are blocked by name and by address. |
| On mobile data (LTE/5G) | **No** | The phone is not on your network. Use device management (Intune, Jamf, Google endpoint management) to set a DNS or web-filter profile on clinic-owned phones. |
| Personal VPN app | **No** | A VPN tunnels past any DNS filter. Block VPN apps with the firewall's application control or device management. |

---

## 6. Test it

### On a laptop, in five minutes (no network changes)

```bash
pip install -e ".[sentry]"
```

```bash
python deploy/sentry/demo.py /tmp/sentry-demo
```

This starts a demo sentry filled with **synthetic** activity (nothing real): DNS on `127.0.0.1:5353`,
console at `https://127.0.0.1:8443` (password `demo-password-123`), staff page at `http://127.0.0.1:8080`.

```bash
dig @127.0.0.1 -p 5353 chatgpt.com
```

```bash
dig @127.0.0.1 -p 5353 wikipedia.org
```

The first answers `0.0.0.0` with an "EDE 15 (Blocked)" note; the second gets a real address (if the
machine can reach Quad9 on port 853). On Windows, `nslookup -port=5353 chatgpt.com 127.0.0.1` does the same.

Then in the console: **Test a site** with `api.openai.com` and device `10.0.10.5` (allowed: the AI
workstation group) versus `10.0.20.11` (blocked); **Requests** shows a request whose reason had a patient's
name and birth date removed before it was saved; **Integrity** > Check the logs.

### On a real network, before going live

1. Set one test laptop's DNS manually to the sentry. `nslookup chatgpt.com` should return `0.0.0.0`;
   `nslookup ontario.ca` a real address.
2. Open `http://<sentry>:8080` on a phone on the Wi-Fi.
3. After DHCP and firewall changes: on a phone, try ChatGPT in the browser and in its app; both should
   fail. Set Android Private DNS to `dns.google`; the phone should lose internet on this Wi-Fi (expected).
4. Run `phi-guard-sentry verify-log` and check the console's Overview.

### Automated tests

`pytest tests/sentry` runs 173 tests: every catalogue entry, 73 everyday names that must never be caught,
DNS over real UDP and TCP sockets, CNAME cloaking, open-resolver refusal, rate limits, all export formats
(the RPZ is parsed as a zone file), firewall rules, the console's login, CSRF and lockout, the staff page,
and a full end-to-end run of the service with HTTPS.

---

## 7. Speed

From `eval/RESULTS_SENTRY.md` (4-core cloud VM, loopback, a local stand-in for the internet DNS server):

| Test | Result |
|---|---:|
| Policy decisions per second | ~200,000 |
| Blocked lookups answered per second | ~4,000 |
| Cached lookups answered per second | ~6,000 |
| Delay added per lookup (median) | 1.2 to 1.9 ms |

100 busy devices make a few hundred lookups per second at peak, well inside this on one core.

---

## 8. Security design (summary)

| Risk | Control |
|---|---|
| The sentry is abused as an open DNS server from the internet | Answers only `allowed_clients` (private ranges by default); everyone else gets REFUSED. Per-device rate limit (200/s); responses are never reflected. |
| Someone reads lookups on the internet link | Upstream DNS over TLS (certificate checked) by default. |
| Someone steals the admin password on the network | Console served only over HTTPS (refuses plain HTTP off-loopback); scrypt password hash; 5 wrong tries lock that address out for 5 minutes. |
| A malicious page drives the admin's browser | `SameSite=Strict`, `HttpOnly` session cookie plus a per-session CSRF token on every change; strict Content-Security-Policy; no framing. |
| The log is quietly edited | SHA-256 hash chain per day file (same format as phi-guard's audit log), plus a separate hash-chained admin audit log. |
| The log becomes a record of staff browsing | Only AI lookups are logged. Devices are pseudonymised (`device-3f9a1c0b2e`, keyed HMAC) by default; IP addresses or nothing are options. Day files are deleted after 90 days. |
| A request form becomes a PHI leak | Reasons go through phi-guard before they are saved. |
| A look-alike domain fronts an AI API | Aliases (CNAMEs) in answers are checked against the AI lists. |
| A bad policy edit takes the site down | The policy is validated before it is saved (every problem listed); saves are atomic; Monitor mode lets you trial changes. |

Full analysis: `docs/THREAT_MODEL.md`, section 7.

---

## 9. Limitations

* **DNS filtering is a speed bump, not a wall.** A VPN, a phone on mobile data, a hard-coded IP address, or
  an AI service on a new domain gets past it. Pair it with device management, firewall application control,
  staff training and an approved alternative. Blocking without offering a safe tool pushes people to their
  personal phones.
* **The catalogue goes out of date.** New AI services launch weekly. It is dated, admins can add their own
  entries, and lists can be shared via exports; there is no automatic update (no outbound calls by design).
* **AI inside allowed apps isn't separable by DNS.** Microsoft 365 Copilot, Gemini in Google Workspace,
  Notion AI and EMR vendors' AI features share their app's domains. Manage them in each app's admin settings.
* **It never looks inside encrypted traffic.** It cannot block `chatgpt.com/some-page` but allow another
  page, and the "blockpage" option only shows the information page for plain-HTTP addresses (HTTPS sites
  show a browser error instead). This is a deliberate choice: intercepting TLS would mean installing a
  certificate on every device and decrypting staff traffic.
* **Single admin account.** No individual admin logins or roles yet; the admin audit log records the
  address of each action.
* **One process.** Good for a clinic; a hospital should use deployment B or run several sentries.
* **Not tested on a production network in this project.** It was tested with automated tests, in a
  hardened container, and with a synthetic demo.

---

## 10. Command line

```text
phi-guard-sentry init --dir DIR --host IP_OR_NAME [--organisation NAME] [--upstream SPEC]
phi-guard-sentry run
phi-guard-sentry check chatgpt.com [--client 10.0.20.15]     # exit code 2 if blocked
phi-guard-sentry categories [-v]
phi-guard-sentry export {rpz,windows-dns,unbound,dnsmasq,adblock,regex,hosts,domains} [--out FILE]
phi-guard-sentry firewall {nftables,iptables,routeros,opnsense,unifi} --sentry IP --lan CIDR [--sentry6 IP] [--no-doh-ips]
phi-guard-sentry verify-log
phi-guard-sentry stats [--days 7]
phi-guard-sentry set-password [--random]
phi-guard-sentry gen-cert --out-dir DIR --host NAME
```

`--config PATH` (or `PHI_GUARD_SENTRY_CONFIG`) selects the configuration; the default is
`/etc/phi-guard-sentry/sentry.json`. `check` and `export` work without a configuration, using the
built-in defaults.
