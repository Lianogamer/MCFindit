# MCFindit

Kleiner Minecraft-Server-Scanner als statische Webseite (GitHub Pages).

## Funktionen

- **IP/Hostname-Scan:** Einzelne Adresse prüfen (z. B. `play.hypixel.net`)
- **Bereichs-Scan:** IPv4-Bereiche scannen (z. B. `192.168.1.1-192.168.1.50` oder `192.168.1.1-50`)
- **Port-Scan:** Mehrere Ports oder Port-Bereiche (z. B. `25565, 25566-25570`)
- **Server finden (Auto-Suche):** Lädt echte Server aus der öffentlichen Minehut-Serverliste und prüft sie live
- **Echte Prüfung:** Jeder Server wird live über die mcsrvstat.us-API geprüft (online/offline, MOTD, Version, Spieler, Icon)
- **Export:** Ergebnisse als JSON herunterladen

## Nutzung

1. `index.html` im Browser öffnen **oder** das Repo per GitHub Pages veröffentlichen.
2. Entweder IP/Domain/Bereich eingeben und **Scan starten** klicken, oder **Server finden** für echte öffentliche Server nutzen.
3. Treffer erscheinen live in der Liste; bei Bedarf als JSON exportieren.

## GitHub Pages

1. Repository auf GitHub pushen.
2. In den Repository-Einstellungen unter **Pages** den Branch (z. B. `main`) und den Ordner `/ (root)` auswählen.
3. Die Seite ist danach über die GitHub-Pages-URL erreichbar.

## Hinweis

- **Keine Fake-/Zufallsdaten:** Die Auto-Suche lädt echte Server aus der öffentlichen [Minehut-API](https://api.minehut.com/servers).
- **Echte Minecraft-Prüfung:** Jeder Treffer wird live über [mcsrvstat.us](https://api.mcsrvstat.us/) geprüft (nur als „online“ markiert, wenn die API den Server als Minecraft-Server bestätigt).
- Browser können keine rohen TCP-Verbindungen aufbauen, deshalb läuft die Prüfung über öffentliche APIs. Für manuelle Bereiche gilt ein Limit von 1024 Zielen pro Scan.
