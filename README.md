# VT Watcher

A small Windows tray app that checks new downloads with [VirusTotal](https://www.virustotal.com) and tells you whether they are safe to open. In English and French.

![Scan history](docs/history.png)

## Install

1. Download `VTWatcher-Setup.exe` from the [latest release](../../releases/latest) and run it. No admin rights needed.
2. Create a free VirusTotal account, copy your API key and paste it in Settings.

The installer is not signed, so Windows may show a SmartScreen warning: choose **More info**, then **Run anyway**.
Needs 64-bit Windows 10 (1809) or later.

## What it does

- Scans new programs, scripts, shortcuts, disc images and the programs inside zip files.
- Explains each result in plain words: what it means, what to do and why. It looks at which antivirus engines reacted, how long VirusTotal has known the file, who signed it and which site it came from.
- Also compares files with the [YARA Forge](https://yarahq.github.io) Core rules on your PC, even offline or without a key. The app downloads the rules and updates them every week. You can turn this off in Settings.
- Warns about programs that pretend to be documents, like `invoice.pdf.exe`.
- Says so when a file could not be checked, and tries again by itself.
- Keeps results that need your attention in the Windows notification center. The rest are short pop-ups that leave nothing behind.
- Watches up to five folders.
- Can move dangerous files to quarantine (off by default).
- Adds "Scan with VT Watcher" to the right-click menu.
- Updates itself when you click **Update now**. It never installs anything without asking, and refuses an installer that is not signed with the project's own update key.

![Explanation of a result](docs/result.png)

![Settings](docs/settings.png)

## Privacy

Files are looked up by fingerprint (SHA-256) first. **Programs and scripts VirusTotal has never seen are uploaded to it**, where its partners and customers can access them. From a zip, only the unknown programs and scripts inside are sent. Right-clicked documents are uploaded only if you agree.

The signature and the download site are read on your PC. Only the name of the site is kept, never the full address.

Your API key is stored encrypted for your Windows account. The app contacts only VirusTotal, and GitHub to look for app updates (once a day) and malware rules (once a week). Comparing files with the rules happens entirely on your PC.

A clean result means no antivirus flagged the file. It is not a guarantee.

## Build

Needs the .NET 9 SDK and [Inno Setup 6](https://jrsoftware.org/isinfo.php).

```
powershell -ExecutionPolicy Bypass -File installer/build.ps1
cd tests && dotnet run
```

The tests use a fake VirusTotal server and a temporary folder.

## License

Copyright (C) 2026 Gabriel Barault

VT Watcher is free software: you can redistribute it and/or modify it under the terms of the [GNU General Public License](LICENSE), version 3 or (at your option) any later version. It comes with no warranty.

The malware rules are matched with [YARA-X](https://github.com/VirusTotal/yara-x), included under its [own license](licenses/YARA-X-LICENSE.txt). The rules come from [YARA Forge](https://github.com/YARAHQ/yara-forge) and are downloaded by the app, not included. Each rule set keeps its own license.

The Inter font is included under its [own license](Fonts/Inter-LICENSE.txt).

Not affiliated with VirusTotal.
