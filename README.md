# v2rayN Risk Tray

A Linux companion for v2rayN. It checks the exit IP through the local v2rayN HTTP proxy and shows the Scamalytics fraud score, VPN, datacenter, and residential proxy indicators.

## Install

Run this from a terminal in your desktop session:

```bash
curl -fsSL https://raw.githubusercontent.com/mteen1/v2rayn-risk-tray/main/install.sh | bash
```

- **GNOME** gets the shield icon in the GNOME Shell top bar. The installer turns off the old standalone service if it finds one. If the icon does not appear, log out and back in, then enable **v2rayN Risk Tray** in the Extensions app. Log out and back in after upgrading an active extension to load the new code.
- **Other Linux desktops** get the standalone tray app as a user systemd service. The desktop needs compatible tray support.

The installer installs missing dependencies on Ubuntu and Debian. On other distributions, the GNOME extension requires Python 3, `glib-compile-schemas`, and Zenity for manual IP lookups. The standalone app requires Python 3 with PyGObject, GTK 3, and a user systemd session. It supports Ayatana AppIndicator where available.

## Use the tray

Open the menu to see the exit IP and its risk indicators. Select **Refresh exit IP** to run a check or **Check an IP...** to look up another address.

On GNOME, **Auto refresh** lets you choose Off, 1 minute, 5 minutes, 15 minutes, or 30 minutes. The default is 5 minutes. Off disables periodic checks. Opening the menu and selecting **Refresh exit IP** still trigger checks.

The default v2rayN HTTP proxy is `http://127.0.0.1:10809`. Set `V2RAYN_PROXY` in the GNOME Shell session environment for the extension, or use `systemctl --user edit v2rayn-risk-tray.service` for the standalone app:

```ini
[Service]
Environment=V2RAYN_PROXY=http://127.0.0.1:10809
```

## Command-line checks

From a source checkout:

```bash
/usr/bin/python3 v2rayn-risk-tray.py --exit-ip
/usr/bin/python3 v2rayn-risk-tray.py --check 1.1.1.1
```
