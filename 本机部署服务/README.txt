PvZ2 Reflourished private deployment service

Service endpoints
  Health:   http://127.0.0.1:8787/health
  Manifest: http://127.0.0.1:8787/manifest.json
  APK:      http://127.0.0.1:8787/apk/PvZ2-Reflourished-1.4.2-private-server.apk
  OBB:      http://127.0.0.1:8787/obb/main.675.com.ea.game.pvz2_rfl.obb
  CDN:      http://127.0.0.1:8787/cdn/

Start the service
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Start-PrivateServer.ps1

Stop the service
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Stop-PrivateServer.ps1

Download the APK from this service and update a connected device
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Download-And-Update.ps1 -DeviceSerial "IP:PORT"

The private APK uses http://127.0.0.1:8787 for OBB and CDN downloads. The
deployment script creates this ADB reverse tunnel automatically:
  adb -s DEVICE reverse tcp:8787 tcp:8787

Keep the PC service and ADB tunnel active while the game downloads missing
resources. Once OBB and CDN are present and verified, normal game use does not
require the tunnel.

The server supports HEAD and HTTP Range requests for resumable OBB downloads.
Request logs are written to requests.log.
