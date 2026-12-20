# MCFindit

Kleiner Minecraft-Server-Scanner als statische Webseite (GitHub Pages).

## Funktionen

- **IP/Hostname-Scan:** Einzelne Adresse prüfen (z. B. `play.hypixel.net`)
- **Bereichs-Scan:** IPv4-Bereiche scannen (z. B. `192.168.1.1-192.168.1.50` oder `192.168.1.1-50`)
- **Port-Scan:** Mehrere Ports oder Port-Bereiche (z. B. `25565, 25566-25570`)
- **Zufallssuche:** Ohne Eingabe zufällige öffentliche IPv4-Adressen suchen (läuft bis „Stoppen“)
- **Live-Ergebnisse:** Status, MOTD, Version, Spielerzahl, Ping und Server-Icon
- **Export:** Ergebnisse als JSON herunterladen

## Nutzung

1. `index.html` im Browser öffnen **oder** das Repo per GitHub Pages veröffentlichen.
2. Entweder IP/Domain/Bereich eingeben und **Scan starten** klicken, oder ohne Eingabe **Zufallssuche** starten.
3. Treffer erscheinen live in der Liste; bei Bedarf als JSON exportieren.

## GitHub Pages

1. Repository auf GitHub pushen.
2. In den Repository-Einstellungen unter **Pages** den Branch (z. B. `main`) und den Ordner `/ (root)` auswählen.
3. Die Seite ist danach über die GitHub-Pages-URL erreichbar.

## Hinweis

Die Prüfung läuft über die öffentliche [mcsrvstat.us API](https://api.mcsrvstat.us/), weil Browser keine rohen TCP-Verbindungen zu Minecraft-Servern aufbauen können. Für große Bereiche gilt ein Limit von 1024 Zielen pro Scan, um die API nicht zu überlasten.
