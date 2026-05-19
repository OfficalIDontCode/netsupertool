# NetSuperTool

A single-exe Windows utility for LAN reconnaissance and network identity management.

Combines two tools in one menu:

1. **LAN Scanner** — lists every device on your Wi-Fi / LAN with IP, MAC, hostname, and vendor.
2. **Identity Spoofer** — changes your machine's MAC address *and* DHCP hostname to look like a different device (Apple, Samsung, Intel, Cisco, Roku, Nest, etc.) to your router. Fully reversible via a saved state file.

## Install

Grab `supertool.exe` from Releases (or build it yourself, see below) and run it. UAC prompt appears — accept. Console window opens with the menu.

That single file is everything. No installer, no dependencies on the target machine beyond .NET 4.x (shipped with all supported Windows versions).

## Features

### Mode 1 — LAN Scan

- Auto-detects active adapter and `/24` subnet via the default route
- Async pings all 254 hosts in parallel (~1.5s total)
- Reads the kernel ARP table for IP → MAC mappings
- Resolves device names via NetBIOS (`nbtstat`) then DNS reverse lookup
- Maps MAC OUI prefixes to vendor names (Apple, Samsung, Intel, Microsoft, Google, Amazon, Roku, Sony, Nintendo, Cisco, Netgear, TP-Link, Ubiquiti, Ring, Sonos, Hikvision, Nest, Tesla, Raspberry Pi, Espressif, and many more)
- Flags your own machine and the gateway in the output
- Writes a CSV (`supertool_lastscan.csv`) for diffing between runs

### Mode 2 — Identity Spoof

Vendor profiles bundle a MAC OUI pool with matching hostname templates so the spoofed identity is internally consistent:

| Profile | What the router sees |
|---------|----------------------|
| Apple   | Apple OUI + `iPhone` / `Alexs-MacBook-Pro` / `iPad-Pro` |
| Samsung | Samsung OUI + `Galaxy-S24` / `SM-G991B` / `SAMSUNG-TV` |
| Intel   | Intel OUI + `DESKTOP-A3F9B2` (Windows default style) |
| Cisco   | Cisco OUI + `RV340` / `Meraki-A1B2` / `AP-C3D4` |
| Roku    | Roku OUI + `Roku-Stick` / `Living-Room-TV` |
| Nest    | Nest OUI + `Nest-Thermostat` / `Nest-Cam-A1B2` |
| Generic | Locally-administered random MAC + `device-A1B2C3` |
| Custom  | You type both |

After generation you get a preview with `[r]eroll`, `[n] edit hostname`, `[m] edit MAC`, or Enter to commit.

On commit the script:
- Writes the MAC override to the adapter's `NetworkAddress` registry value
- Writes the DHCP hostname to `Tcpip\Parameters\Hostname` and `NV Hostname`
- Disables + re-enables the adapter
- Forces `ipconfig /release` + `/renew` so the router immediately picks up the new identity
- Reads the MAC and hostname back, flags any rejected change

### Mode 3 — Restore

First spoof saves the original MAC and hostname to `supertool_state.json`. Restore reads that file and reverses everything cleanly.

## Build from source

Requires Windows + PowerShell 5.1+ (Win10/11 default).

```powershell
git clone https://github.com/YOURUSER/netsupertool
cd netsupertool
powershell -ExecutionPolicy Bypass -File build.ps1
```

`build.ps1` installs the `ps2exe` module to CurrentUser scope if missing, then compiles `supertool.ps1` into `supertool.exe` with an admin manifest baked in. Drop an `supertool.ico` next to `build.ps1` if you want a custom icon.

## Files

```
supertool.ps1   - source (everything is here)
build.ps1       - compile-to-exe wrapper
README.md       - this file
supertool.exe   - built output (committed to Releases, not the repo)
```

Runtime files created next to the exe:
```
supertool_state.json    - backup of original MAC + hostname (created on first spoof)
supertool_lastscan.csv  - last LAN scan results (overwritten each scan)
```

## How spoofing works (technical)

**MAC override** is the standard Windows method: the network class GUID
`{4d36e972-e325-11ce-bfc1-08002be10318}` has a subkey per NIC under
`HKLM\SYSTEM\CurrentControlSet\Control\Class\`. Setting the `NetworkAddress`
string value (12 hex chars, no separators) and bouncing the adapter overrides
the hardware MAC. Some Wi-Fi drivers (Intel AX2xx, certain Realtek chips)
silently reject non-locally-administered MACs — the Generic profile uses an LA
bit-set MAC which every driver accepts.

**DHCP hostname** (Option 12) is controlled by the `Hostname` and `NV Hostname`
string values under `HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters`.
The DHCP client reads these on every DISCOVER and the router displays them
in its admin panel's device list. Changing them and forcing a DHCP renewal
updates the router-visible name without a reboot.

**Note**: this changes the *DHCP* hostname, not the *NetBIOS* computer name
(`hostname` command, file-share announcements). The router doesn't care about
NetBIOS — only the DHCP Option 12 value. To change the NetBIOS/computer name
too, use `Rename-Computer` + reboot.

## Caveats

- Tool requires admin (registry writes + adapter restart).
- Spoofing MAC/hostname on networks you don't own may violate the network
  operator's terms of service. You're responsible for how you use it.
- Some captive-portal Wi-Fi systems bind your session to your *original* MAC;
  changing it after auth disconnects you. Spoof *before* connecting.
- Vendor OUI table is embedded and finite. Unknown vendors show as `-` in the
  scan output. Extend the `Register-Vendor` calls in `supertool.ps1` if you
  hit a device whose vendor matters to you.

## License

MIT, or whatever you want — pick one before publishing.
