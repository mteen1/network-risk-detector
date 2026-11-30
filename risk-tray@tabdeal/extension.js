import Gio from 'gi://Gio';
import GLib from 'gi://GLib';
import St from 'gi://St';
import GObject from 'gi://GObject';
import {Extension} from 'resource:///org/gnome/shell/extensions/extension.js';
import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import * as PanelMenu from 'resource:///org/gnome/shell/ui/panelMenu.js';
import * as PopupMenu from 'resource:///org/gnome/shell/ui/popupMenu.js';

const INTERVAL_KEY = 'refresh-interval';
const MODE_KEY = 'connection-mode';
const PORT_KEY = 'proxy-port';
const INTERVALS = [
    [0, 'Off'],
    [60, 'Every minute'],
    [300, 'Every 5 minutes'],
    [900, 'Every 15 minutes'],
    [1800, 'Every 30 minutes'],
];

function riskBadge(label, present) {
    return present ? `🔴 ${label}: Yes` : `🟢 ${label}: No`;
}

function scoreBadge(score) {
    if (score == null)
        return '⚪ Fraud score: ?';
    const marker = score <= 20 ? '🟢' : score <= 50 ? '🟠' : '🔴';
    return `${marker} Fraud score: ${score}`;
}

function countryFlag(countryCode) {
    const code = String(countryCode || '').trim().toUpperCase();
    if (!/^[A-Z]{2}$/.test(code))
        return '';
    return [...code].map(letter => String.fromCodePoint(0x1F1E6 + letter.charCodeAt(0) - 65)).join('');
}

function locationLabel(result) {
    const place = [result.city, result.country]
        .filter(value => value && value.trim() && value.trim().toLowerCase() !== 'n/a')
        .join(', ');
    return [countryFlag(result.country_code), place].filter(Boolean).join(' ') || 'Location unavailable';
}

function run(argv, callback) {
    let proc;
    try {
        proc = Gio.Subprocess.new(argv, Gio.SubprocessFlags.STDOUT_PIPE | Gio.SubprocessFlags.STDERR_MERGE);
    } catch (e) {
        callback({error: e.message});
        return;
    }
    proc.communicate_utf8_async(null, null, (_p, result) => {
        try {
            const [, out] = proc.communicate_utf8_finish(result);
            try {
                callback(JSON.parse(out));
            } catch (_e) {
                callback({ip: out.trim()});
            }
        } catch (e) {
            callback({error: e.message});
        }
    });
}

function checkArgs(helper, settings, extra = []) {
    const mode = settings.get_string(MODE_KEY);
    const args = ['/usr/bin/python3', helper, ...extra, '--mode', mode];
    if (mode === 'proxy')
        args.push('--proxy-port', String(settings.get_uint(PORT_KEY)));
    return args;
}

const Indicator = GObject.registerClass(class Indicator extends PanelMenu.Button {
    _init(settings, helper) {
        super._init(0.0, 'Network Risk Detector');
        this._helper = helper;
        this._settings = settings;
        this._refreshSource = 0;
        this._refreshPending = false;
        this._customLookupPending = false;
        this._lookupVersion = 0;
        this._destroyed = false;
        const panelBox = new St.BoxLayout({style_class: 'panel-status-menu-box'});
        panelBox.add_child(new St.Icon({icon_name: 'security-high-symbolic', style_class: 'system-status-icon'}));
        this.panelLocation = new St.Label({text: '...'});
        panelBox.add_child(this.panelLocation);
        this.add_child(panelBox);
        this.status = new PopupMenu.PopupMenuItem('Checking exit IP...', {reactive: false});
        this.status.label.clutter_text.ellipsize = 3;
        this.menu.addMenuItem(this.status);
        this.riskDetails = new PopupMenu.PopupMenuItem('', {reactive: false});
        this.riskDetails.label.clutter_text.line_wrap = true;
        this.riskDetails.label.clutter_text.ellipsize = 0;
        this.menu.addMenuItem(this.riskDetails);
        this.riskDetails.actor.hide();
        this.menu.addMenuItem(new PopupMenu.PopupSeparatorMenuItem());
        const refresh = new PopupMenu.PopupMenuItem('Refresh exit IP');
        refresh.connect('activate', () => this.refresh());
        this.menu.addMenuItem(refresh);
        const autoRefresh = new PopupMenu.PopupSubMenuMenuItem('Auto refresh');
        const intervalItems = INTERVALS.map(([seconds, label]) => {
            const item = new PopupMenu.PopupMenuItem(label);
            item.connect('activate', () => settings.set_uint(INTERVAL_KEY, seconds));
            autoRefresh.menu.addMenuItem(item);
            return [seconds, item];
        });
        this.menu.addMenuItem(autoRefresh);
        const modeMenu = new PopupMenu.PopupSubMenuMenuItem('Connection mode');
        const modeItems = [['auto', 'Auto-detect proxy'], ['proxy', 'HTTP proxy port'], ['tun', 'TUN mode']].map(([value, label]) => {
            const item = new PopupMenu.PopupMenuItem(label);
            item.connect('activate', () => settings.set_string(MODE_KEY, value));
            modeMenu.menu.addMenuItem(item);
            return [value, item];
        });
        this.menu.addMenuItem(modeMenu);
        const port = new PopupMenu.PopupMenuItem('Set proxy port...');
        port.connect('activate', () => {
            run(['/usr/bin/zenity', '--entry', '--title=Network Risk Detector', '--text=Enter local HTTP proxy port', `--entry-text=${settings.get_uint(PORT_KEY)}`], result => {
                const value = Number(result.ip);
                if (Number.isInteger(value) && value > 0 && value <= 65535)
                    settings.set_uint(PORT_KEY, value);
            });
        });
        this.menu.addMenuItem(port);
        const updateInterval = () => {
            const seconds = settings.get_uint(INTERVAL_KEY);
            for (const [value, item] of intervalItems)
                item.setOrnament(value === seconds ? PopupMenu.Ornament.DOT : PopupMenu.Ornament.NONE);
            this._scheduleRefresh(seconds);
        };
        const updateMode = () => {
            const value = settings.get_string(MODE_KEY);
            for (const [mode, item] of modeItems)
                item.setOrnament(mode === value ? PopupMenu.Ornament.DOT : PopupMenu.Ornament.NONE);
            this.refresh();
        };
        const settingsId = settings.connect(`changed::${INTERVAL_KEY}`, updateInterval);
        const modeId = settings.connect(`changed::${MODE_KEY}`, updateMode);
        const portId = settings.connect(`changed::${PORT_KEY}`, () => this.refresh());
        this.connect('destroy', () => {
            this._destroyed = true;
            settings.disconnect(settingsId);
            settings.disconnect(modeId);
            settings.disconnect(portId);
            this._scheduleRefresh(0);
        });
        const custom = new PopupMenu.PopupMenuItem('Check an IP...');
        custom.connect('activate', () => this.customLookup());
        this.menu.addMenuItem(custom);
        this.menu.connect('open-state-changed', (_menu, open) => { if (open) this.refresh(); });
        updateInterval();
        updateMode();
        this.refresh();
    }

    _scheduleRefresh(seconds) {
        if (this._refreshSource) {
            GLib.Source.remove(this._refreshSource);
            this._refreshSource = 0;
        }
        if (seconds > 0) {
            this._refreshSource = GLib.timeout_add_seconds(GLib.PRIORITY_DEFAULT, seconds, () => {
                this.refresh();
                return GLib.SOURCE_CONTINUE;
            });
        }
    }

    refresh() {
        if (this._destroyed || this._refreshPending || this._customLookupPending)
            return;
        this._refreshPending = true;
        const version = this._lookupVersion;
        run(checkArgs(this._helper, this._settings, ['--exit-ip']), result => {
            this._refreshPending = false;
            if (!this._destroyed && version === this._lookupVersion)
                this.show(result);
        });
    }

    customLookup() {
        if (this._destroyed || this._customLookupPending)
            return;
        this._customLookupPending = true;
        this._lookupVersion++;
        run(['/usr/bin/zenity', '--entry', '--title=Network Risk Detector', '--text=Enter an IP address'], result => {
            if (this._destroyed)
                return;
            if (!result.ip) {
                this._customLookupPending = false;
                return;
            }
            run(checkArgs(this._helper, this._settings, ['--check', result.ip]), checked => {
                this._customLookupPending = false;
                if (!this._destroyed)
                    this.show(checked, 'IP lookup');
            });
        });
    }

    show(result, label = 'Exit IP') {
        if (result.error) {
            this.status.label.text = `Risk error: ${result.error}`;
            this.panelLocation.text = 'Error';
            this.riskDetails.actor.hide();
            return;
        }
        const location = locationLabel(result);
        this.status.label.text = `${label}: ${result.ip} | ${location}`;
        this.panelLocation.text = location;
        this.riskDetails.label.text = [
            scoreBadge(result.score),
            riskBadge('VPN', result.vpn),
            riskBadge('Datacenter', result.datacenter),
            riskBadge('Residential proxy', result.residential_proxy),
        ].join(' | ');
        this.riskDetails.actor.show();
    }
});

export default class RiskTrayExtension extends Extension {
    enable() {
        const helper = GLib.build_filenamev([this.path, 'v2rayn-risk-tray.py']);
        this._indicator = new Indicator(this.getSettings(), helper);
        Main.panel.addToStatusArea(this.uuid, this._indicator, 1, 'right');
    }

    disable() {
        this._indicator?.destroy();
        this._indicator = null;
    }
}
