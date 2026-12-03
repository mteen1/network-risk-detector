import Clutter from 'gi://Clutter';
import Gio from 'gi://Gio';
import GLib from 'gi://GLib';
import St from 'gi://St';
import GObject from 'gi://GObject';
import {Extension} from 'resource:///org/gnome/shell/extensions/extension.js';
import {LookupClient} from './lookup.js';
import * as ModalDialog from 'resource:///org/gnome/shell/ui/modalDialog.js';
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
    return [countryFlag(result.country_code), place].filter(Boolean).join(' ') || 'Location unavailable';
}

function riskLines(result) {
    return [
        scoreBadge(result.score),
        riskBadge('VPN', result.vpn),
        riskBadge('Datacenter', result.datacenter),
        riskBadge('Residential proxy', result.residential_proxy),
    ];
}

const Indicator = GObject.registerClass(class Indicator extends PanelMenu.Button {
    _init(settings) {
        super._init(0.0, 'Network Risk Detector');
        this._client = new LookupClient();
        this._settings = settings;
        this._refreshSource = 0;
        this._refreshRequest = null;
        this._dialog = null;
        this._destroyed = false;
        this.panelFlag = new St.Label({
            text: '🌐',
            y_align: Clutter.ActorAlign.CENTER,
            style: 'padding: 0 4px;',
        });
        this.add_child(this.panelFlag);
        this.status = new PopupMenu.PopupMenuItem('Checking exit IP...', {reactive: false});
        this.status.set_style('padding-top: 10px;');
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
        port.connect('activate', () => this.openEntry('Local HTTP proxy port',
            String(settings.get_uint(PORT_KEY)), 'Save', (value, dialog, message) => {
                const number = Number(value);
                if (/^\d+$/.test(value) && number >= 1 && number <= 65535) {
                    settings.set_uint(PORT_KEY, number);
                    dialog.close();
                } else {
                    message.text = 'Enter a port between 1 and 65535.';
                }
            }));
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
            this.refresh(true);
        };
        const settingsId = settings.connect(`changed::${INTERVAL_KEY}`, updateInterval);
        const modeId = settings.connect(`changed::${MODE_KEY}`, updateMode);
        const portId = settings.connect(`changed::${PORT_KEY}`, () => this.refresh(true));
        this.connect('destroy', () => {
            this._destroyed = true;
            this._refreshRequest?.cancel();
            this._dialog?.destroy();
            this._client.destroy();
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

    check(ip, cancellable) {
        return this._client.check(ip, this._settings.get_string(MODE_KEY),
            this._settings.get_uint(PORT_KEY), cancellable);
    }

    async refresh(replace = false) {
        if (this._destroyed || (this._refreshRequest && !replace))
            return;
        this._refreshRequest?.cancel();
        const request = new Gio.Cancellable();
        this._refreshRequest = request;
        try {
            const result = await this.check(null, request);
            if (!request.is_cancelled())
                this.showExitResult(result);
        } catch (error) {
            if (!request.is_cancelled())
                this.showExitResult({error: error.message});
        } finally {
            if (request === this._refreshRequest)
                this._refreshRequest = null;
        }
    }

    openEntry(title, initial, action, submit) {
        if (this._dialog || this._destroyed)
            return;
        this.menu.close();
        const dialog = new ModalDialog.ModalDialog();
        this._dialog = dialog;
        dialog.connect('destroy', () => { this._dialog = null; });
        const message = new St.Label({text: title, style: 'max-width: 32em;'});
        message.clutter_text.line_wrap = true;
        const entry = new St.Entry({text: initial, can_focus: true, accessible_name: title});
        dialog.contentLayout.add_child(message);
        dialog.contentLayout.add_child(entry);
        const confirm = () => submit(entry.get_text().trim(), dialog, message, entry);
        dialog.setButtons([
            {label: 'Cancel', key: Clutter.KEY_Escape, action: () => dialog.close()},
            {label: action, action: confirm},
        ]);
        entry.clutter_text.connect('activate', confirm);
        dialog.setInitialKeyFocus(entry);
        if (!dialog.open())
            dialog.destroy();
    }

    customLookup() {
        this.openEntry('Enter an IP address', '', 'Check', async (ip, dialog, message, entry) => {
            if (!entry.visible)
                return;
            entry.hide();
            message.text = 'Checking IP…';
            const request = new Gio.Cancellable();
            dialog.connect('destroy', () => request.cancel());
            dialog.setButtons([{label: 'Cancel', key: Clutter.KEY_Escape, action: () => {
                request.cancel();
                dialog.close();
            }}]);
            let text;
            try {
                const result = await this.check(ip, request);
                text = [`IP: ${result.ip}`, locationLabel(result), '', ...riskLines(result)].join('\n');
            } catch (error) {
                text = error.message;
            }
            if (!request.is_cancelled()) {
                message.text = text;
                dialog.setButtons([{label: 'OK', default: true, action: () => dialog.close()}]);
            }
        });
    }

    showExitResult(result) {
        if (result.error) {
            this.status.label.text = `Risk error: ${result.error}`;
            this.panelFlag.text = '🌐';
            this.riskDetails.actor.hide();
            return;
        }
        this.status.label.text = `Exit IP: ${result.ip}\n${locationLabel(result)}`;
        this.panelFlag.text = countryFlag(result.country_code) || '🌐';
        this.riskDetails.label.text = riskLines(result).join(' | ');
        this.riskDetails.actor.show();
    }
});

export default class RiskTrayExtension extends Extension {
    enable() {
        this._indicator = new Indicator(this.getSettings());
        Main.panel.addToStatusArea(this.uuid, this._indicator, 1, 'right');
    }

    disable() {
        this._indicator?.destroy();
        this._indicator = null;
    }
}
