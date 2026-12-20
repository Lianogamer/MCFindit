# MCFindit

A small static Minecraft server scanner for GitHub Pages.

## Features

- **Manual scan:** Check a single IP/hostname or an IPv4 range (e.g. `play.hypixel.net`, `192.168.1.1-192.168.1.50`, `192.168.1.1-50`)
- **Port scan:** Multiple ports or port ranges (e.g. `25565, 25566-25570`)
- **Find Servers:** Loads real Minehut servers and verifies them live, then (with no name filter) keeps going with continuous internet IP/port scanning so it doesn't stop at 60
- **Name filter:** Type a name like `lifesteal` and use **Find Servers** to filter real Minehut servers
- **Internet Scan:** Continuously tries public IPv4 addresses and checks each one for a real Minecraft server (runs until Stop)
- **MOTD-focused results:** Shows server MOTD, version, players, icon, host/IP, and latency
- **Real verification:** Every result is checked live via the mcsrvstat.us API (marked online only when confirmed as a Minecraft server)
- **Java/Bedrock:** Switchable platform mode
- **Export:** Download results as JSON

## Usage

1. Open `index.html` locally, or publish the repo with GitHub Pages.
2. Choose a mode:
   - **Start Scan**: manually check an IP/domain/range
   - **Find Servers**: load/filter real Minehut servers, then continue scanning public IPs automatically (when no name filter)
   - **Internet Scan**: keep scanning public IPs until you press Stop
3. Results appear live in the list; export as JSON if needed.

## GitHub Pages

1. Push this folder to a GitHub repository.
2. In repository settings, enable **Pages** for the `main`/`master` branch (root).
3. Open the published GitHub Pages URL.

## Notes

- **No fake data:** results come from real API responses (Minehut list + mcsrvstat.us status checks).
- **Real Minecraft check:** a server is marked online only when the status API confirms it.
- **Internet Scan:** real continuous checks, but hit rate across the whole internet is naturally low and API limits may slow it down.
- Browsers cannot open raw TCP Minecraft connections, so checks are done through public APIs.
