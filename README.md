# MCFindit

Kleiner Minecraft-Server-Scanner als statische Webseite (GitHub Pages).

## Funktionen

- **IP/Hostname-Scan:** Einzelne Adresse prüfen (z. B. `play.hypixel.net`)
- **Bereichs-Scan:** IPv4-Bereiche scannen (z. B. `192.168.1.1-192.168.1.50` oder `192.168.1.1-50`)
- **Port-Scan:** Mehrere Ports oder Port-Bereiche (z. B. `25565, 25566-25570`)
- **Server finden (Auto-Suche):** Lädt echte Server aus der öffentlichen Minehut-Serverliste und prüft sie live
- **Internet-Scan:** Probiert laufend öffentliche IPv4-Adressen durch (bis Stop) und prüft jede echt per API
- **Echte Prüfung:** Jeder Server wird live über die mcsrvstat.us-API geprüft (online/offline, MOTD, Version, Spieler, Icon)
- **Java/Bedrock:** Umschaltbarer Prüfmodus
- **Export:** Ergebnisse als JSON herunterladen

## Nutzung

1. `index.html` im Browser öffnen **oder** das Repo per GitHub Pages veröffentlichen.
2. Modus wählen:
   - **Scan starten**: IP/Domain/Bereich manuell prüfen
   - **Server finden**: echte Minehut-Server laden/filtern und live prüfen
   - **Internet-Scan**: läuft weiter und probiert öffentliche IPs durch (Stop zum Beenden)
3. Treffer erscheinen live in der Liste; bei Bedarf als JSON exportieren.

## GitHub Pages

1. Repository auf GitHub pushen.
2. In den Repository-Einstellungen unter **Pages** den Branch (z. B. `main`) und den Ordner `/ (root)` auswählen.
3. Die Seite ist danach über die GitHub-Pages-URL erreichbar.

## Hinweis

- **Keine Fake-Daten:** Ergebnisse kommen aus echten API-Antworten (Minehut-Liste + mcsrvstat.us-Statusprüfung).
- **Echte Minecraft-Prüfung:** Nur wenn die Status-API einen Server als online/Minecraft bestätigt, wird er als gefunden markiert.
- **Internet-Scan:** Probiert echte öffentliche IPs laufend durch, aber die Trefferquote im ganzen Internet ist naturgemäß niedrig und API-Limits können bremsen.
- Browser können keine rohen TCP-Verbindungen aufbauen, deshalb läuft die Prüfung über öffentliche APIs. Für manuelle Bereiche gilt ein Limit von 1024 Zielen pro Scan.
