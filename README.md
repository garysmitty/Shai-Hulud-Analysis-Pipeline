# Shai-Hulud Analysis Pipeline

A malware triage pipeline I built for the initial Shai-Hulud supply chain threat. It takes a list of compromised npm packages, pulls the malicious scripts from an archive source, hashes and deduplicates them, and unpacks the bundled code so analysts can extract real indicators of compromise (IOCs).

## How It Works

1. **Input:** A CSV of compromised packages and versions.
2. **Locate:** Read each package's `package.json` to find the script that runs on install (`postinstall`).
3. **Collect:** Download that script from the archive source, with automatic back-off when rate limited.
4. **Hash:** Record MD5, SHA-1 and SHA-256 for every file, producing a blocklist-ready CSV.
5. **Deduplicate:** Group hundreds of packages down to the few unique malware variants.
6. **Unpack:** Unbundle and deobfuscate each unique variant with [webcrack](https://github.com/j4k0xb/webcrack) so its behavior and indicators can be read.
