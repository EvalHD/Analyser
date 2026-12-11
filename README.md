# apkdecomp Android App (v4.2.1)

Native Android-App auf Basis von `apkdecomp 4.2.0` zum sicheren Analysieren von APK-, XAPK- und APKS-Archiven direkt auf dem Smartphone.

## Funktionen
- Auswahl beliebiger `.apk`, `.xapk` und `.apks`-Dateien über den Android-Dateiauswahldialog
- ZIP-Sicherheitsprüfung (Path Traversal, NUL-Bytes, absolute Pfade, Duplikate, Kompressionsrate, Größenlimits)
- Automatische Split-APK-Extraktion und Einzelanalyse
- SHA-256-Berechnung mit Ein-Klick-Kopierfunktion
- Erkennung von 8 Engines (Unity IL2CPP, Unity Mono, Flutter, React Native, Xamarin/.NET, Cordova/Ionic, Unreal Engine, Godot) inklusive Hinweisen
- Export & Teilen als `REPORT.json`, `REPORT.html` und `REPORT.txt`

## Build über GitHub Actions
Der Workflow `.github/workflows/build-apk.yml` baut die APK automatisch bei jedem Push und stellt sie unter **Actions → Artifacts** zum Download bereit.
