# Network Risk Detector

A Linux tray companion that checks the exit IP and shows its Scamalytics city, country, country flag, fraud score, VPN, datacenter, and residential proxy indicators.

## Install

Run this from a terminal in your desktop session:

```bash
curl -fsSL https://raw.githubusercontent.com/mteen1/network-risk-detector/master/install.sh | bash
```

- **GNOME** gets the exit country flag in the GNOME Shell top bar. The installer turns off the old standalone service if it finds one. If the icon does not appear, log out and back in, then enable **Network Risk Detector** in the Extensions app. Log out and back in after upgrading an active extension to load the new code.
- **Other Linux desktops** get the standalone tray app as a user systemd service. The desktop needs compatible tray support.

The installer installs missing dependencies on Ubuntu and Debian. On other distributions, the GNOME extension requires the libsoup 3 GObject bindings and `glib-compile-schemas`. The standalone app requires Python 3 with PyGObject, GTK 3, an emoji font, and a user systemd session. It supports Ayatana AppIndicator where available.

## Use the tray

Open the menu to see the exit IP, city, country, country flag, and its risk indicators. The closed tray shows only the flag when the exit country is known. Select **Refresh exit IP** to run a check or **Check an IP...** to look up another address. Its result stays in a separate window until you dismiss it with **OK**, even while the exit IP refreshes.

On GNOME, **Auto refresh** lets you choose Off, 1 minute, 5 minutes, 15 minutes, or 30 minutes. The default is 5 minutes. Off disables periodic checks. Opening the menu and selecting **Refresh exit IP** still trigger checks.

The connection menu supports **Auto-detect proxy**, **HTTP proxy port**, and **TUN mode**. On GNOME, auto-detect uses the configured system proxy. If that proxy is unreachable, the tray shows an error. When no system proxy is configured, it probes common local HTTP proxy ports. For a fixed port, use the **Set proxy port...** menu item. TUN mode uses the normal system route, which is suitable when the VPN client has installed a TUN route.

For the standalone app, set `RISK_DETECTOR_MODE` to `auto`, `proxy`, or `tun`, and set `RISK_DETECTOR_PROXY_PORT` when using proxy mode:

```ini
[Service]
Environment=RISK_DETECTOR_MODE=proxy
Environment=RISK_DETECTOR_PROXY_PORT=10809
```

## Command-line checks

From a source checkout:

```bash
/usr/bin/python3 v2rayn-risk-tray.py --exit-ip
/usr/bin/python3 v2rayn-risk-tray.py --check 1.1.1.1
```

## Package the GNOME extension

From the repository root, include the lookup module when building the extension ZIP:

```bash
gnome-extensions pack --force --extra-source=lookup.js risk-tray@tabdeal
```
