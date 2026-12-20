/**
 * MCFindit - Minecraft Server Scanner
 * Browser-side scanner that checks servers via the public mcsrvstat.us API.
 * (Browsers cannot open raw TCP sockets, so we use a status API.)
 */
(() => {
  "use strict";

  // ---------- DOM ----------
  const ipInput = document.getElementById("ipInput");
  const portsInput = document.getElementById("portsInput");
  const platformInput = document.getElementById("platformInput");
  const concurrencyInput = document.getElementById("concurrencyInput");
  const scanBtn = document.getElementById("scanBtn");
  const randomBtn = document.getElementById("randomBtn");
  const internetScanBtn = document.getElementById("internetScanBtn");
  const stopBtn = document.getElementById("stopBtn");
  const exportBtn = document.getElementById("exportBtn");
  const showOfflineEl = document.getElementById("showOffline");
  const statusIndicator = document.getElementById("statusIndicator");
  const statusText = document.getElementById("statusText");
  const progressFill = document.getElementById("progressFill");
  const progressTrack = document.querySelector(".progress-track");
  const statChecked = document.getElementById("statChecked");
  const statFound = document.getElementById("statFound");
  const statTotal = document.getElementById("statTotal");
  const resultsList = document.getElementById("resultsList");

  // ---------- State ----------
  const MAX_TARGETS = 1024;
  const DEFAULT_CONCURRENCY = 10;
  const REQUEST_TIMEOUT_MS = 12000;
  const DISCOVERY_BATCH_SIZE = 60;
  const INTERNET_BATCH_SIZE = 40;

  let abortController = null;
  let scanning = false;
  let results = []; // { address, port, host, data, online, error, ts }
  let checkedCount = 0;
  let foundCount = 0;
  let totalCount = 0;
  let discoveryOffset = 0;
  let discoveryCache = null; // { fetchedAt, servers: [...] }

  // ---------- Utilities ----------
  function setStatus(message, mode) {
    statusText.textContent = message;
    statusIndicator.className = "status-indicator" + (mode ? " " + mode : "");
  }

  function setProgress(done, total) {
    const pct = total > 0 ? Math.round((done / total) * 100) : 0;
    progressFill.style.width = pct + "%";
    progressTrack.setAttribute("aria-valuenow", String(pct));
  }

  function updateStats() {
    statChecked.textContent = String(checkedCount);
    statFound.textContent = String(foundCount);
    statTotal.textContent = String(totalCount);
  }

  function isValidIPv4(ip) {
    const parts = ip.trim().split(".");
    if (parts.length !== 4) return false;
    return parts.every((p) => {
      if (!/^\d{1,3}$/.test(p)) return false;
      const n = Number(p);
      return n >= 0 && n <= 255 && String(n) === String(Number(p));
    });
  }

  function ipToInt(ip) {
    const parts = ip.split(".").map(Number);
    return ((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3];
  }

  function intToIp(int) {
    return [
      (int >>> 24) & 255,
      (int >>> 16) & 255,
      (int >>> 8) & 255,
      int & 255,
    ].join(".");
  }

  function parsePortToken(token) {
    const t = token.trim();
    if (!t) return [];
    const rangeMatch = t.match(/^(\d{1,5})\s*-\s*(\d{1,5})$/);
    if (rangeMatch) {
      let a = Number(rangeMatch[1]);
      let b = Number(rangeMatch[2]);
      if (a > b) [a, b] = [b, a];
      const out = [];
      for (let p = a; p <= b; p++) {
        if (p >= 1 && p <= 65535) out.push(p);
      }
      return out;
    }
    if (/^\d{1,5}$/.test(t)) {
      const p = Number(t);
      if (p >= 1 && p <= 65535) return [p];
    }
    return null; // invalid
  }

  function parsePorts(raw) {
    const parts = raw.split(/[\s,;]+/).filter(Boolean);
    if (parts.length === 0) return { ports: [25565], error: null };
    const seen = new Set();
    const ports = [];
    for (const part of parts) {
      const parsed = parsePortToken(part);
      if (parsed === null) {
        return { ports: [], error: "Ungültiger Port: \"" + part + "\". Erlaubt sind 1-65535, z. B. 25565 oder 25565-25570." };
      }
      for (const p of parsed) {
        if (!seen.has(p)) {
          seen.add(p);
          ports.push(p);
        }
      }
    }
    if (ports.length === 0) {
      return { ports: [], error: "Keine gültigen Ports angegeben." };
    }
    return { ports, error: null };
  }

  function parseSingleTargetToken(raw, ports) {
    let input = raw.trim();
    if (!input) return { targets: [], error: null };

    // Strip protocol if someone pastes a URL
    input = input.replace(/^https?:\/\//i, "").replace(/\/.*$/, "").trim();
    if (!input) return { targets: [], error: null };

    // Range forms (only when it clearly looks like an IPv4 range):
    // 1) 192.168.0.1-192.168.0.20
    // 2) 192.168.0.1-20 (last octet range)
    const rangeDash = input.match(/^(.+?)\s*-\s*(.+)$/);
    if (rangeDash) {
      const left = rangeDash[1].trim();
      const right = rangeDash[2].trim();
      const looksLikeIpRange = isValidIPv4(left) && (/^\d{1,3}$/.test(right) || isValidIPv4(right));

      if (looksLikeIpRange) {
        if (isValidIPv4(left) && isValidIPv4(right)) {
          const start = ipToInt(left);
          const end = ipToInt(right);
          if (end < start) {
            return { targets: [], error: "Der IP-Bereich ist ungültig: Ende liegt vor dem Start (" + input + ")." };
          }
          const targets = [];
          for (let i = start; i <= end; i++) {
            const host = intToIp(i);
            for (const port of ports) targets.push({ host, port });
          }
          return { targets, error: null };
        }

        // last-octet shorthand: 192.168.0.1-50
        const shortMatch = input.match(/^(\d{1,3}\.\d{1,3}\.\d{1,3}\.)(\d{1,3})\s*-\s*(\d{1,3})$/);
        if (shortMatch) {
          const base = shortMatch[1];
          const a = Number(shortMatch[2]);
          const b = Number(shortMatch[3]);
          const startOct = Math.min(a, b);
          const endOct = Math.max(a, b);
          if (startOct < 0 || endOct > 255) {
            return { targets: [], error: "Ungültiger IPv4-Bereich: " + input };
          }
          const startIp = base + startOct;
          const endIp = base + endOct;
          if (!isValidIPv4(startIp) || !isValidIPv4(endIp)) {
            return { targets: [], error: "Ungültiger IPv4-Bereich: " + input };
          }
          const targets = [];
          for (let n = startOct; n <= endOct; n++) {
            const host = base + n;
            for (const port of ports) targets.push({ host, port });
          }
          return { targets, error: null };
        }

        return { targets: [], error: "Could not parse IP range: " + input };
      }
      // Otherwise it's probably a hostname with a hyphen (e.g. my-server.example.com) — fall through.
    }

    // Single target (hostname, domain, or IPv4). May include port.
    let host = input;
    let portsToUse = ports;

    // Handle host:port for a single target
    const bracketMatch = input.match(/^\[([^\]]+)\]:(\d{1,5})$/);
    if (bracketMatch) {
      host = bracketMatch[1].trim();
      const p = Number(bracketMatch[2]);
      if (p >= 1 && p <= 65535) portsToUse = [p];
    } else {
      // host:port (but avoid breaking plain hostnames; only if last colon segment is numeric port)
      const colonMatch = input.match(/^([^:]+):(\d{1,5})$/);
      if (colonMatch) {
        const possibleHost = colonMatch[1].trim();
        const p = Number(colonMatch[2]);
        // Only treat as host:port when it looks like a hostname/ip (no spaces)
        if (possibleHost && !/\s/.test(possibleHost) && p >= 1 && p <= 65535) {
          host = possibleHost;
          portsToUse = [p];
        }
      }
    }

    // Basic sanity check
    if (/\s/.test(host) || !host) {
      return { targets: [], error: "Ungültige Adresse: \"" + raw.trim() + "\"" };
    }

    const targets = portsToUse.map((port) => ({ host, port }));
    return { targets, error: null };
  }

  function parseTargets(raw, ports) {
    const input = raw.trim();
    if (!input) {
      return { targets: [], error: "Please enter an IP, hostname, or range." };
    }

    // Split by newlines, commas, semicolons (but not inside the obvious range syntax)
    // First normalize: replace commas/semicolons with newlines, then split.
    const tokens = input
      .split(/[\n,;]+/)
      .map((t) => t.trim())
      .filter(Boolean);

    const targets = [];
    const seen = new Set();

    for (const token of tokens) {
      const parsed = parseSingleTargetToken(token, ports);
      if (parsed.error) return { targets: [], error: parsed.error };
      for (const t of parsed.targets) {
        const key = t.host.toLowerCase() + ":" + t.port;
        if (!seen.has(key)) {
          seen.add(key);
          targets.push(t);
        }
      }
    }

    if (targets.length === 0) {
      return { targets: [], error: "Keine gültigen Ziele gefunden." };
    }
    if (targets.length > MAX_TARGETS) {
      return { targets: [], error: "Too many targets (" + targets.length + "). Max " + MAX_TARGETS + " per scan." };
    }
    return { targets, error: null };
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function normalizeMotd(data) {
    if (!data || !data.motd) return "";
    // mcsrvstat.us provides motd.clean (array of lines) and motd.raw
    if (Array.isArray(data.motd.clean) && data.motd.clean.length > 0) {
      return data.motd.clean.join("\n").trim();
    }
    if (Array.isArray(data.motd.raw) && data.motd.raw.length > 0) {
      return data.motd.raw.join("\n").replace(/§[0-9a-gk-or]/gi, "").trim();
    }
    return "";
  }

  function getVersion(data) {
    if (!data) return "—";
    if (typeof data.version === "string" && data.version) return data.version;
    if (data.version && typeof data.version === "object" && data.version.name_clean) return data.version.name_clean;
    if (Array.isArray(data.version) && data.version.length) return data.version.join(", ");
    if (data.protocol && data.protocol.name) return data.protocol.name;
    return "—";
  }

  function getPlayers(data) {
    if (!data || !data.players) return { online: null, max: null };
    const online = typeof data.players.online === "number" ? data.players.online : null;
    const max = typeof data.players.max === "number" ? data.players.max : null;
    return { online, max };
  }

  function getIcon(data) {
    if (data && typeof data.icon === "string" && data.icon.startsWith("data:image/")) {
      return data.icon;
    }
    return null;
  }

  function formatAddress(host, port) {
    return host + ":" + port;
  }

  function normalizeServerName(name) {
    return String(name || "").trim();
  }

  function minehutServerToTarget(server) {
    const name = normalizeServerName(server.name);
    if (!name) return null;
    // Minehut servers are reachable as <name>.minehut.gg (Java).
    const host = name.toLowerCase() + ".minehut.gg";
    return { host, port: 25565, source: "minehut", name: name };
  }

  async function fetchMinehutServers(signal) {
    const res = await fetch("https://api.minehut.com/servers", {
      method: "GET",
      headers: { "Accept": "application/json" },
      signal,
      cache: "no-store",
    });
    if (!res.ok) {
      throw new Error("Minehut API HTTP " + res.status);
    }
    const data = await res.json();
    const list = Array.isArray(data.servers) ? data.servers : [];
    return list;
  }

  function isPublicIPv4Int(n) {
    const a = (n >>> 24) & 255;
    const b = (n >>> 16) & 255;
    const c = (n >>> 8) & 255;
    const d = n & 255;
    if (a === 0 || a === 10 || a === 127) return false;
    if (a === 100 && b >= 64 && b <= 127) return false;
    if (a === 169 && b === 254) return false;
    if (a === 172 && b >= 16 && b <= 31) return false;
    if (a === 192 && b === 168) return false;
    if (a === 192 && b === 0) return false;
    if (a === 198 && (b === 18 || b === 19)) return false;
    if (a === 198 && b === 51 && c === 100) return false;
    if (a === 203 && b === 0 && c === 113) return false;
    if (a >= 224) return false;
    if (d === 0 || d === 255) return false;
    return true;
  }

  function randomPublicIPv4() {
    for (let tries = 0; tries < 80; tries++) {
      const n = (Math.floor(Math.random() * 0xffffffff) >>> 0);
      if (isPublicIPv4Int(n)) return intToIp(n);
    }
    return [Math.floor(Math.random() * 223) + 1, Math.floor(Math.random() * 256), Math.floor(Math.random() * 256), Math.floor(Math.random() * 254) + 1].join(".");
  }

  // ---------- Rendering ----------
  function renderResults() {
    const showOffline = showOfflineEl.checked;
    const visible = showOffline ? results : results.filter((r) => r.online);

    if (visible.length === 0) {
      const hasAny = results.length > 0;
      resultsList.innerHTML =
        '<div class="empty-state" id="emptyState">' +
          '<div class="empty-icon" aria-hidden="true">' +
            '<svg viewBox="0 0 24 24" width="40" height="40" fill="none" stroke="currentColor" stroke-width="1.5">' +
              '<rect x="3" y="3" width="7" height="7" rx="1"></rect>' +
              '<rect x="14" y="3" width="7" height="7" rx="1"></rect>' +
              '<rect x="3" y="14" width="7" height="7" rx="1"></rect>' +
              '<rect x="14" y="14" width="7" height="7" rx="1"></rect>' +
            '</svg>' +
          '</div>' +
          '<p class="empty-title">' + (hasAny ? "No online servers in this view" : "No results yet") + '</p>' +
          '<p class="empty-text">' + (hasAny
            ? "Aktiviere \"Auch Offline anzeigen\", um alle geprüften Adressen zu sehen."
            : "Start a scan to find Minecraft servers and their MOTDs.") + '</p>' +
        '</div>';
      return;
    }

    // Show newest found first for online, keep stable order by original index
    const sorted = visible.slice().sort((a, b) => {
      if (a.online !== b.online) return a.online ? -1 : 1;
      return a.index - b.index;
    });

    resultsList.innerHTML = sorted.map((r) => buildCardHTML(r)).join("");
  }

  function buildCardHTML(r) {
    const addr = formatAddress(r.host, r.port);
    const icon = r.online ? getIcon(r.data) : null;
    const motd = r.online ? normalizeMotd(r.data) : "";
    const version = r.online ? getVersion(r.data) : "—";
    const players = r.online ? getPlayers(r.data) : { online: null, max: null };
    const hostname = r.data && r.data.hostname ? String(r.data.hostname) : "";
    const ip = r.data && r.data.ip ? String(r.data.ip) : "";

    const iconHTML = icon
      ? '<img class="server-icon" src="' + escapeHtml(icon) + '" alt="Server-Icon" width="64" height="64" loading="lazy">'
      : '<span class="server-icon-placeholder" aria-hidden="true">MC</span>';

    const badgeHTML = r.online
      ? '<span class="badge badge-online"><span class="badge-dot" aria-hidden="true"></span>Online</span>'
      : '<span class="badge badge-offline"><span class="badge-dot" aria-hidden="true"></span>Offline</span>';

    const motdHTML = motd
      ? '<p class="server-motd">' + escapeHtml(motd) + '</p>'
      : '<p class="server-motd muted">' + (r.online ? "Keine MOTD verfügbar." : (r.error ? escapeHtml(r.error) : "Offline or no Minecraft response.")) + '</p>';

    const playerValue = (players.online !== null && players.max !== null)
      ? escapeHtml(String(players.online)) + ' <span>/ ' + escapeHtml(String(players.max)) + '</span>'
      : '<span>—</span>';

    const metaParts = [];
    if (r.sourceName) {
      metaParts.push('<span class="meta-item"><span class="meta-label">Quelle:</span><span class="meta-value">' + escapeHtml(r.sourceName) + ' (Minehut)</span></span>');
    }
    if (hostname && hostname !== r.host) {
      metaParts.push('<span class="meta-item"><span class="meta-label">Host:</span><span class="meta-value">' + escapeHtml(hostname) + '</span></span>');
    }
    if (ip && ip !== r.host) {
      metaParts.push('<span class="meta-item"><span class="meta-label">IP:</span><span class="meta-value">' + escapeHtml(ip) + '</span></span>');
    }
    metaParts.push('<span class="meta-item"><span class="meta-label">Version:</span><span class="meta-value">' + escapeHtml(version) + '</span></span>');
    metaParts.push('<span class="meta-item"><span class="meta-label">Port:</span><span class="meta-value">' + escapeHtml(String(r.port)) + '</span></span>');

    const latencyHTML = typeof r.latencyMs === "number"
      ? '<div class="latency">' + escapeHtml(String(r.latencyMs)) + ' ms</div>'
      : '';

    return (
      '<article class="server-card' + (r.online ? '' : ' is-offline') + '" data-address="' + escapeHtml(addr) + '">' +
        '<div class="server-icon-wrap">' + iconHTML + '</div>' +
        '<div class="server-main">' +
          '<div class="server-top">' +
            '<h3 class="server-address">' + escapeHtml(addr) + '</h3>' +
            badgeHTML +
          '</div>' +
          motdHTML +
          '<div class="server-meta">' + metaParts.join("") + '</div>' +
        '</div>' +
        '<div class="server-side">' +
          '<div class="player-count">' + playerValue + '</div>' +
          '<div class="player-label">Spieler</div>' +
          latencyHTML +
          '<button class="btn btn-ghost btn-small copy-btn" type="button" data-copy="' + escapeHtml(addr) + '">Adresse kopieren</button>' +
        '</div>' +
      '</article>'
    );
  }

  // ---------- Scanning ----------
  function getPlatform() {
    const v = platformInput ? String(platformInput.value || "java").toLowerCase() : "java";
    return v === "bedrock" ? "bedrock" : "java";
  }

  function getStatusApiBase(platform) {
    return platform === "bedrock"
      ? "https://api.mcsrvstat.us/bedrock/3/"
      : "https://api.mcsrvstat.us/3/";
  }

  async function fetchServerStatus(host, port, signal) {
    const address = host + ":" + port;
    const platform = getPlatform();
    const url = getStatusApiBase(platform) + encodeURIComponent(address);
    const started = performance.now();

    const timeout = new AbortController();
    const timer = setTimeout(() => timeout.abort(new Error("timeout")), REQUEST_TIMEOUT_MS);

    // Combine external abort + timeout
    const onAbort = () => timeout.abort(signal.reason);
    if (signal) {
      if (signal.aborted) timeout.abort(signal.reason);
      else signal.addEventListener("abort", onAbort, { once: true });
    }

    try {
      const res = await fetch(url, {
        method: "GET",
        headers: { "Accept": "application/json" },
        signal: timeout.signal,
        cache: "no-store",
      });
      const latencyMs = Math.round(performance.now() - started);
      if (!res.ok) {
        throw new Error("HTTP " + res.status);
      }
      const data = await res.json();
      return { ok: true, data, latencyMs };
    } catch (err) {
      const latencyMs = Math.round(performance.now() - started);
      if (signal && signal.aborted) {
        return { ok: false, aborted: true, error: "Cancelled", latencyMs };
      }
      const msg = err && err.name === "AbortError"
        ? "Zeitüberschreitung"
        : (err && err.message ? err.message : "Request failed");
      return { ok: false, error: msg, latencyMs };
    } finally {
      clearTimeout(timer);
      if (signal) signal.removeEventListener("abort", onAbort);
    }
  }

  function getConcurrency() {
    let concurrency = Number(concurrencyInput.value);
    if (!Number.isFinite(concurrency) || concurrency < 1) concurrency = DEFAULT_CONCURRENCY;
    if (concurrency > 50) concurrency = 50;
    concurrencyInput.value = String(concurrency);
    return concurrency;
  }

  function setScanningUI(active) {
    scanning = active;
    scanBtn.disabled = active;
    randomBtn.disabled = active;
    if (internetScanBtn) internetScanBtn.disabled = active;
    stopBtn.disabled = !active;
    exportBtn.disabled = active || results.length === 0;
  }

  async function scanTargetList(targets, options) {
    const opts = options || {};
    const modeLabel = opts.modeLabel || "Scan";
    const concurrency = getConcurrency();

    abortController = new AbortController();
    results = [];
    checkedCount = 0;
    foundCount = 0;
    totalCount = targets.length;

    setScanningUI(true);
    updateStats();
    setProgress(0, totalCount);
    setStatus(modeLabel + ": " + totalCount + " Ziel" + (totalCount === 1 ? "" : "e") + " …", "running");
    renderResults();

    let nextIndex = 0;

    async function worker() {
      while (true) {
        if (abortController.signal.aborted) return;
        const i = nextIndex++;
        if (i >= targets.length) return;

        const target = targets[i];
        setStatus("Prüfe " + formatAddress(target.host, target.port) + " (" + (checkedCount + 1) + "/" + totalCount + ") …", "running");

        const res = await fetchServerStatus(target.host, target.port, abortController.signal);
        if (res.aborted) return;

        const online = !!(res.ok && res.data && res.data.online);
        const entry = {
          index: i,
          host: target.host,
          port: target.port,
          online: online,
          data: res.ok ? res.data : null,
          error: res.ok ? null : (res.error || "Unknown error"),
          latencyMs: typeof res.latencyMs === "number" ? res.latencyMs : null,
          ts: new Date().toISOString(),
        };

        results.push(entry);
        checkedCount += 1;
        if (online) foundCount += 1;

        updateStats();
        setProgress(checkedCount, totalCount);
        renderResults();
      }
    }

    const workerCount = Math.min(concurrency, targets.length);
    const workers = [];
    for (let w = 0; w < workerCount; w++) workers.push(worker());

    try {
      await Promise.all(workers);
    } catch (_) {
      // ignore; individual errors handled per target
    }

    const wasAborted = abortController.signal.aborted;
    setScanningUI(false);
    abortController = null;

    setProgress(checkedCount, totalCount);
    updateStats();
    renderResults();

    if (wasAborted) {
      setStatus("Scan gestoppt. " + checkedCount + " von " + totalCount + " geprüft, " + foundCount + " gefunden.", "error");
    } else if (foundCount > 0) {
      setStatus("Fertig. " + foundCount + " Server gefunden (" + checkedCount + " geprüft).", "done");
    } else {
      setStatus("Fertig. Keine online Minecraft-Server gefunden (" + checkedCount + " geprüft).", "done");
    }
  }

  async function runScan() {
    if (scanning) return;

    // Manual scan starts fresh (separate from auto-discovery paging).
    discoveryOffset = 0;

    const rawIp = ipInput.value;
    const rawPorts = portsInput.value;

    const portResult = parsePorts(rawPorts);
    if (portResult.error) {
      setStatus(portResult.error, "error");
      portsInput.focus();
      return;
    }

    const targetResult = parseTargets(rawIp, portResult.ports);
    if (targetResult.error) {
      setStatus(targetResult.error, "error");
      ipInput.focus();
      return;
    }

    const targets = targetResult.targets;
    if (targets.length === 0) {
      setStatus("No targets to scan.", "error");
      return;
    }

    await scanTargetList(targets, { modeLabel: "Scan" });
  }

  async function runRandomScan() {
    // "Find Servers": loads real servers from Minehut, then continues with internet scanning.
    if (scanning) return;

    const searchTermRaw = ipInput.value.trim().toLowerCase();
    const isNameFilter = !!searchTermRaw && !searchTermRaw.includes(".") && !searchTermRaw.includes(":") && !/\d{1,3}\s*-\s*\d{1,3}/.test(searchTermRaw);

    // If input is a concrete address/range, use normal scan.
    if (searchTermRaw && !isNameFilter) {
      return runScan();
    }

    const concurrency = getConcurrency();
    const portResult = parsePorts(portsInput.value);
    const ports = portResult.error ? [getPlatform() === "bedrock" ? 19132 : 25565] : portResult.ports;

    abortController = new AbortController();
    setScanningUI(true);
    setProgress(0, 1);
    setStatus("Loading real server list (Minehut) ?", "running");

    let minehutList = [];
    try {
      const now = Date.now();
      if (!discoveryCache || !discoveryCache.fetchedAt || (now - discoveryCache.fetchedAt) > 60000) {
        minehutList = await fetchMinehutServers(abortController.signal);
        discoveryCache = { fetchedAt: now, servers: minehutList };
        discoveryOffset = 0;
      } else {
        minehutList = discoveryCache.servers;
      }
    } catch (err) {
      // If Minehut fails but no filter was requested, fall back to internet scan.
      if (!isNameFilter) {
        minehutList = [];
      } else {
        const aborted = abortController && abortController.signal.aborted;
        setScanningUI(false);
        abortController = null;
        if (aborted) setStatus("Discovery stopped.", "error");
        else setStatus("Could not load server list: " + (err && err.message ? err.message : "Error") + ". Please try again.", "error");
        return;
      }
    }

    // Reset for a fresh run (no manual paging stop at 60).
    results = [];
    checkedCount = 0;
    foundCount = 0;
    totalCount = 0;
    discoveryOffset = 0;
    updateStats();
    renderResults();

    const prepared = minehutList
      .map((s) => {
        const name = normalizeServerName(s.name);
        const playerCount = s && s.playerData && typeof s.playerData.playerCount === "number" ? s.playerData.playerCount : 0;
        const online = !!(s && (s.online || s.connectable || playerCount > 0));
        const category = String((s && (s.category || "")) || "").toLowerCase();
        const tags = Array.isArray(s && s.tags) ? s.tags.join(" ").toLowerCase() : "";
        const haystack = (name + " " + category + " " + tags).toLowerCase();
        return { server: s, name, playerCount, onlineHint: online, haystack };
      })
      .filter((x) => x.name)
      .filter((x) => {
        if (!searchTermRaw) return true;
        if (!isNameFilter) return true;
        return x.haystack.includes(searchTermRaw);
      })
      .sort((a, b) => {
        if (b.onlineHint !== a.onlineHint) return b.onlineHint ? 1 : -1;
        if (b.playerCount !== a.playerCount) return b.playerCount - a.playerCount;
        return a.name.localeCompare(b.name);
      });

    const seenKeys = new Set();
    let nextIndex = 0;
    let consecutiveErrors = 0;
    let stoppedBecauseErrorBurst = false;

    async function scanTargetsBatch(targets, label) {
      let cursor = 0;
      async function worker() {
        while (true) {
          if (!abortController || abortController.signal.aborted) return;
          const i = cursor++;
          if (i >= targets.length) return;
          const target = targets[i];
          totalCount = Math.max(totalCount, checkedCount + (targets.length - i));
          setStatus(label + ": checking " + formatAddress(target.host, target.port) + " (" + (checkedCount + 1) + " checked, " + foundCount + " found) ?", "running");
          const res = await fetchServerStatus(target.host, target.port, abortController.signal);
          if (res.aborted) return;
          const online = !!(res.ok && res.data && res.data.online);
          const entry = {
            index: nextIndex++,
            host: target.host,
            port: target.port,
            online,
            data: res.ok ? res.data : null,
            error: res.ok ? null : (res.error || "Unknown error"),
            latencyMs: typeof res.latencyMs === "number" ? res.latencyMs : null,
            ts: new Date().toISOString(),
            source: target.source || null,
            sourceName: target.sourceName || null,
          };
          results.push(entry);
          checkedCount += 1;
          if (online) { foundCount += 1; consecutiveErrors = 0; }
          else if (res.ok) { consecutiveErrors = 0; }
          else { consecutiveErrors += 1; }
          updateStats();
          setProgress((checkedCount % 100), 100);
          renderResults();
          if (consecutiveErrors >= 60) {
            stoppedBecauseErrorBurst = true;
            if (abortController) abortController.abort(new Error("error-burst"));
            return;
          }
        }
      }
      const workers = [];
      for (let w = 0; w < Math.min(concurrency, Math.max(1, targets.length)); w++) workers.push(worker());
      await Promise.all(workers);
    }

    // 1) Real Minehut servers (all matching, in batches) - no 60-item stop.
    if (prepared.length > 0) {
      for (let offset = 0; offset < prepared.length; offset += DISCOVERY_BATCH_SIZE) {
        if (!abortController || abortController.signal.aborted) break;
        const batch = prepared.slice(offset, offset + DISCOVERY_BATCH_SIZE);
        const targets = [];
        for (const item of batch) {
          const t = minehutServerToTarget(item.server);
          if (!t) continue;
          const key = t.host.toLowerCase() + ":" + t.port;
          if (seenKeys.has(key)) continue;
          seenKeys.add(key);
          t.sourceName = item.name;
          targets.push(t);
        }
        if (targets.length > 0) {
          await scanTargetsBatch(targets, "Minehut servers");
        }
      }
    }

    // 2) If no name filter, continue forever with non-Minehut internet IP scanning.
    if (!isNameFilter && !stoppedBecauseErrorBurst && abortController && !abortController.signal.aborted) {
      async function internetWorker() {
        while (true) {
          if (!abortController || abortController.signal.aborted) return;
          const host = randomPublicIPv4();
          const port = ports[Math.floor(Math.random() * ports.length)];
          const key = host.toLowerCase() + ":" + port;
          if (seenKeys.has(key)) continue;
          seenKeys.add(key);
          if (seenKeys.size > 200000) seenKeys.clear();
          totalCount = checkedCount + 1;
          setStatus("Internet scan (non-Minehut): checking " + formatAddress(host, port) + " (" + (checkedCount + 1) + " checked, " + foundCount + " found) ?", "running");
          const res = await fetchServerStatus(host, port, abortController.signal);
          if (res.aborted) return;
          const online = !!(res.ok && res.data && res.data.online);
          const entry = {
            index: nextIndex++,
            host, port, online,
            data: res.ok ? res.data : null,
            error: res.ok ? null : (res.error || "Unknown error"),
            latencyMs: typeof res.latencyMs === "number" ? res.latencyMs : null,
            ts: new Date().toISOString(),
            source: "internet-scan",
          };
          results.push(entry);
          if (!online) {
            // keep memory bounded
            let offlineKept = 0;
            for (let r = results.length - 1; r >= 0; r--) {
              if (!results[r].online) { offlineKept++; if (offlineKept > 500) results.splice(r, 1); }
            }
          }
          checkedCount += 1;
          if (online) { foundCount += 1; consecutiveErrors = 0; }
          else if (res.ok) { consecutiveErrors = 0; }
          else { consecutiveErrors += 1; }
          updateStats();
          setProgress((checkedCount % 100), 100);
          renderResults();
          if (consecutiveErrors >= 80) {
            stoppedBecauseErrorBurst = true;
            if (abortController) abortController.abort(new Error("error-burst"));
            return;
          }
        }
      }
      const workers = [];
      for (let w = 0; w < concurrency; w++) workers.push(internetWorker());
      try { await Promise.all(workers); } catch (_) {}
    }

    const wasAborted = abortController ? abortController.signal.aborted : true;
    setScanningUI(false);
    abortController = null;
    totalCount = checkedCount;
    updateStats();
    setProgress(1, 1);
    renderResults();

    if (stoppedBecauseErrorBurst) {
      setStatus("Scan stopped: too many API errors in a row. " + checkedCount + " checked, " + foundCount + " real Minecraft servers found.", "error");
    } else if (wasAborted) {
      setStatus("Scan stopped. " + checkedCount + " checked, " + foundCount + " real Minecraft servers found.", "error");
    } else {
      setStatus("Done. " + checkedCount + " checked, " + foundCount + " real Minecraft servers found.", foundCount > 0 ? "done" : "done");
    }
  }

  async function runInternetScan() {
    if (scanning) return;

    const portResult = parsePorts(portsInput.value);
    if (portResult.error) {
      setStatus(portResult.error, "error");
      portsInput.focus();
      return;
    }

    const ports = portResult.ports;
    const concurrency = getConcurrency();
    const seen = new Set();

    abortController = new AbortController();
    results = [];
    checkedCount = 0;
    foundCount = 0;
    totalCount = 0;
    setScanningUI(true);
    updateStats();
    setProgress(0, 1);
    setStatus("Internet-Scan gestartet: prüfe laufend öffentliche IPs (echte mcsrvstat.us-Prüfung) …", "running");
    renderResults();

    let nextIndex = 0;
    let stoppedBecauseErrorBurst = false;
    let consecutiveErrors = 0;

    function nextTarget() {
      for (let tries = 0; tries < 200; tries++) {
        const host = randomPublicIPv4();
        const port = ports[Math.floor(Math.random() * ports.length)];
        const key = host.toLowerCase() + ":" + port;
        if (seen.has(key)) continue;
        seen.add(key);
        // prevent unbounded memory growth in very long sessions
        if (seen.size > 200000) seen.clear();
        return { host, port };
      }
      return { host: randomPublicIPv4(), port: ports[0] || 25565 };
    }

    async function worker() {
      while (true) {
        if (!abortController || abortController.signal.aborted) return;
        const target = nextTarget();
        const i = nextIndex++;
        totalCount = checkedCount + 1;

        setStatus("Internet-Scan: prüfe " + formatAddress(target.host, target.port) + " (" + (checkedCount + 1) + " geprüft, " + foundCount + " gefunden) …", "running");

        const res = await fetchServerStatus(target.host, target.port, abortController.signal);
        if (res.aborted) return;

        const online = !!(res.ok && res.data && res.data.online);
        const entry = {
          index: i,
          host: target.host,
          port: target.port,
          online: online,
          data: res.ok ? res.data : null,
          error: res.ok ? null : (res.error || "Unknown error"),
          latencyMs: typeof res.latencyMs === "number" ? res.latencyMs : null,
          ts: new Date().toISOString(),
          source: "internet-scan",
        };

        // Keep memory bounded: store all online hits, but only last 500 offline entries.
        results.push(entry);
        if (!online) {
          let offlineKept = 0;
          for (let r = results.length - 1; r >= 0; r--) {
            if (!results[r].online) {
              offlineKept++;
              if (offlineKept > 500) {
                results.splice(r, 1);
              }
            }
          }
        }

        checkedCount += 1;
        if (online) {
          foundCount += 1;
          consecutiveErrors = 0;
        } else if (res.ok) {
          consecutiveErrors = 0;
        } else {
          consecutiveErrors += 1;
        }

        updateStats();
        setProgress((checkedCount % 100), 100);
        renderResults();

        if (consecutiveErrors >= 60) {
          stoppedBecauseErrorBurst = true;
          if (abortController) abortController.abort(new Error("error-burst"));
          return;
        }
      }
    }

    const workers = [];
    for (let w = 0; w < concurrency; w++) workers.push(worker());

    try {
      await Promise.all(workers);
    } catch (_) {
      // ignore
    }

    const wasAborted = abortController ? abortController.signal.aborted : true;
    setScanningUI(false);
    abortController = null;
    totalCount = checkedCount;
    updateStats();
    setProgress(1, 1);
    renderResults();

    if (stoppedBecauseErrorBurst) {
      setStatus("Internet-Scan gestoppt: zu viele API-Fehler hintereinander. " + checkedCount + " geprüft, " + foundCount + " echte Minecraft-Server gefunden.", "error");
    } else if (wasAborted) {
      setStatus("Internet-Scan gestoppt. " + checkedCount + " geprüft, " + foundCount + " echte Minecraft-Server gefunden.", "error");
    } else {
      setStatus("Internet-Scan beendet. " + checkedCount + " geprüft, " + foundCount + " echte Minecraft-Server gefunden.", "done");
    }
  }

  function stopScan() {
    if (abortController) {
      abortController.abort(new Error("stopped"));
      setStatus("Scan wird gestoppt …", "running");
      stopBtn.disabled = true;
    }
  }

  function exportResults() {
    if (results.length === 0) return;
    const payload = {
      exportedAt: new Date().toISOString(),
      tool: "MCFindit",
      platform: getPlatform(),
      totalChecked: checkedCount,
      totalFound: foundCount,
      results: results
        .slice()
        .sort((a, b) => a.index - b.index)
        .map((r) => ({
          host: r.host,
          port: r.port,
          address: formatAddress(r.host, r.port),
          online: r.online,
          latencyMs: r.latencyMs,
          version: r.online ? getVersion(r.data) : null,
          players: r.online ? getPlayers(r.data) : null,
          motd: r.online ? normalizeMotd(r.data) : null,
          hostname: r.data && r.data.hostname ? r.data.hostname : null,
          ip: r.data && r.data.ip ? r.data.ip : null,
          source: r.source || null,
          sourceName: r.sourceName || null,
          error: r.error || null,
          checkedAt: r.ts,
        })),
    };

    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    const stamp = new Date().toISOString().replace(/[:.]/g, "-");
    a.href = url;
    a.download = "mcfindit-scan-" + stamp + ".json";
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  }

  function saveSettings() {
    try {
      const data = {
        ports: portsInput.value,
        concurrency: concurrencyInput.value,
        platform: getPlatform(),
        showOffline: !!showOfflineEl.checked,
      };
      localStorage.setItem("mcfindit.settings", JSON.stringify(data));
    } catch (_) {
      // ignore
    }
  }

  function loadSettings() {
    try {
      const raw = localStorage.getItem("mcfindit.settings");
      if (!raw) return;
      const data = JSON.parse(raw);
      if (data && typeof data === "object") {
        if (typeof data.ports === "string") portsInput.value = data.ports;
        if (typeof data.concurrency === "string" || typeof data.concurrency === "number") concurrencyInput.value = String(data.concurrency);
        if (data.platform === "bedrock" || data.platform === "java") platformInput.value = data.platform;
        if (typeof data.showOffline === "boolean") showOfflineEl.checked = data.showOffline;
      }
    } catch (_) {
      // ignore
    }
  }

  // ---------- Events ----------
  scanBtn.addEventListener("click", runScan);
  randomBtn.addEventListener("click", runRandomScan);
  if (internetScanBtn) internetScanBtn.addEventListener("click", runInternetScan);
  stopBtn.addEventListener("click", stopScan);
  exportBtn.addEventListener("click", exportResults);
  showOfflineEl.addEventListener("change", () => { saveSettings(); renderResults(); });

  resultsList.addEventListener("click", async (e) => {
    const btn = e.target.closest("[data-copy]");
    if (!btn) return;
    const value = btn.getAttribute("data-copy") || "";
    if (!value) return;
    try {
      await navigator.clipboard.writeText(value);
      const old = btn.textContent;
      btn.textContent = "Copied!";
      setTimeout(() => { btn.textContent = old; }, 1200);
    } catch (_) {
      // fallback
      const ta = document.createElement("textarea");
      ta.value = value;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      try { document.execCommand("copy"); btn.textContent = "Copied!"; setTimeout(() => { btn.textContent = "Copy address"; }, 1200); } catch (_) {}
      document.body.removeChild(ta);
    }
  });

  [portsInput, concurrencyInput, platformInput].forEach((el) => {
    el.addEventListener("change", saveSettings);
  });

  platformInput.addEventListener("change", () => {
    const p = getPlatform();
    const current = portsInput.value.trim();
    if (p === "bedrock" && (current === "25565" || current === "")) {
      portsInput.value = "19132";
    } else if (p === "java" && current === "19132") {
      portsInput.value = "25565";
    }
    saveSettings();
  });

  // Allow Ctrl+Enter to start scan from inputs
  [ipInput, portsInput, concurrencyInput].forEach((el) => {
    el.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        runScan();
      }
    });
  });

  // Initial render
  loadSettings();
  updateStats();
  setProgress(0, 0);
  setStatus("Bereit. Manueller Scan, „Server finden“ (echte Liste) oder „Internet-Scan“ (läuft laufend durch öffentliche IPs).", "");
  renderResults();
})();
