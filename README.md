# MCFindit

A small static Minecraft server scanner for GitHub Pages.

## Features

- **Manual scan:** Check a single IP/hostname or an IPv4 range (e.g. `play.hypixel.net`, `192.168.1.1-192.168.1.50`, `192.168.1.1-50`)
- **Port scan:** Multiple ports or port ranges (e.g. `25565, 25566-25570`)
- **Auto Scan:** Continuously scans public IPs and selected ports to find Minecraft servers (runs until Stop)
- **MOTD-focused results:** Shows server MOTD, version, players, icon, host/IP, and latency
- **Real verification:** Every result is checked live via the mcsrvstat.us API (marked online only when confirmed as a Minecraft server)
- **Java/Bedrock:** Switchable platform mode
- **Export:** Download results as JSON

## Usage

1. Open `index.html` locally, or publish the repo with GitHub Pages.
2. Choose a mode:
   - **Start Scan**: manually check an IP/domain/range
   - **Auto Scan**: keep scanning public IPs and ports until you press Stop
3. Results appear live in the list; export as JSON if needed.

## Real local port scanner (no API)

Browsers cannot do raw TCP port scanning. For real port scanning (no API), use the included Node.js scanner:

```bash
# Scan a target/range
node port-scan.mjs --target play.hypixel.net --ports 25565
node port-scan.mjs --range 192.168.1.1-192.168.1.255 --ports 25565-25570 --concurrency 200

# Infinite random internet scan (real TCP + Minecraft status ping)
node port-scan.mjs --random --ports 25565 --concurrency 300 --out results.json
```

It does real TCP connects and a Minecraft Java status handshake (MOTD/version/players) without any web API.

## Notes

- **GitHub Pages UI:** uses `mcsrvstat.us` because browsers cannot open raw TCP sockets.
- **Local scanner:** `port-scan.mjs` does real port scanning with no API.
- **Auto Scan:** hit rate across the whole internet is naturally low; use your own ranges for best results.
