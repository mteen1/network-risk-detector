import Gio from 'gi://Gio';
import GLib from 'gi://GLib';
import Soup from 'gi://Soup?version=3.0';

const EXIT_URL = 'https://api.ipify.org';
const PROXY_PORTS = [10809, 10808, 7890, 7891, 8080, 3128];

function localProxy(port) {
    if (!Number.isInteger(port) || port < 1 || port > 65535)
        throw new Error('Proxy port must be between 1 and 65535.');
    return `http://127.0.0.1:${port}`;
}

function systemProxy(cancellable) {
    const resolver = Gio.ProxyResolver.get_default();
    return new Promise((resolve, reject) => {
        resolver.lookup_async(EXIT_URL, cancellable, (source, result) => {
            try {
                const [first] = source.lookup_finish(result);
                resolve(first && first !== 'direct://' ? first : null);
            } catch (error) {
                reject(error);
            }
        });
    });
}

function normalizeIp(input) {
    let host = input.trim();
    if (/^https?:\/\//i.test(host))
        host = GLib.Uri.parse(host, GLib.UriFlags.NONE).get_host() ?? '';
    const address = Gio.InetAddress.new_from_string(host);
    if (!address)
        throw new Error('Enter a valid IPv4 or IPv6 address.');
    return address.to_string();
}

function parseRisk(page) {
    const score = /Fraud Score:\s*(\d+)/i.exec(page);
    const fields = new Map();
    const cells = /<th\b[^>]*>\s*([^<>]+?)\s*<\/th>\s*<td\b[^>]*>([\s\S]*?)<\/td>/gi;
    for (const [, label, cell] of page.matchAll(cells)) {
        const value = /<div\b[^>]*>\s*([^<>]+?)\s*<\/div>/i.exec(cell)?.[1] ?? cell;
        fields.set(label.trim(), value.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim());
    }
    const yes = value => /^(yes|true|1)$/i.test(value ?? '');
    if (!score && !fields.has('Country Code') && !fields.has('Anonymizing VPN'))
        throw new Error('Scamalytics returned no risk details.');
    return {
        score: score ? Number(score[1]) : null,
        vpn: yes(fields.get('Anonymizing VPN')),
        datacenter: yes(fields.get('Datacenter') ?? fields.get('Server')),
        residential_proxy: yes(fields.get('Residential Proxy')),
        city: fields.get('City'),
        country: fields.get('Country Name') ?? fields.get('Country'),
        country_code: fields.get('Country Code'),
    };
}

export class LookupClient {
    constructor() {
        this.sessions = new Map();
    }

    async fetch(url, proxy, cancellable, timeout = 20) {
        const key = `${proxy}:${timeout}`;
        if (!this.sessions.has(key)) {
            this.sessions.set(key, new Soup.Session({
                proxy_resolver: Gio.SimpleProxyResolver.new(proxy, null),
                timeout,
                user_agent: 'network-risk-detector/1.0',
            }));
        }
        const session = this.sessions.get(key);
        const message = Soup.Message.new('GET', url);
        // A tunnel opened before a v2rayN profile switch can still use the old exit.
        if (url === EXIT_URL)
            message.add_flags(Soup.MessageFlags.NEW_CONNECTION);
        const bytes = await new Promise((resolve, reject) => {
            session.send_and_read_async(message, GLib.PRIORITY_DEFAULT, cancellable, (source, result) => {
                try {
                    resolve(source.send_and_read_finish(result));
                } catch (error) {
                    reject(error);
                }
            });
        });
        if (message.status_code < 200 || message.status_code >= 300)
            throw new Error(`${message.get_uri().get_host()} returned HTTP ${message.status_code}`);
        return new TextDecoder().decode(bytes.get_data());
    }

    async check(input, mode, configuredPort, cancellable) {
        let ip = input === null ? null : normalizeIp(input);
        let proxy = mode === 'proxy' ? localProxy(configuredPort) : null;
        if (mode === 'auto') {
            const override = GLib.getenv('RISK_DETECTOR_PROXY_PORT');
            proxy = override ? localProxy(Number(override)) : await systemProxy(cancellable);
            if (!proxy) {
                for (const candidate of PROXY_PORTS) {
                    const route = localProxy(candidate);
                    try {
                        const exitIp = normalizeIp(await this.fetch(EXIT_URL, route, cancellable, 2));
                        ip ??= exitIp;
                        proxy = route;
                        break;
                    } catch (error) {
                        if (cancellable.is_cancelled())
                            throw error;
                    }
                }
            }
        }
        ip ??= normalizeIp(await this.fetch(EXIT_URL, proxy, cancellable));
        const page = await this.fetch(`https://scamalytics.com/ip/${encodeURIComponent(ip)}`, proxy, cancellable);
        return {ip, ...parseRisk(page)};
    }

    destroy() {
        for (const session of this.sessions.values())
            session.abort();
        this.sessions.clear();
    }
}
