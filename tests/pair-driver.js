// Test-only extension for the pairing notification.
import Gio from 'gi://Gio';
import GLib from 'gi://GLib';
import Shell from 'gi://Shell';
import {Extension} from 'resource:///org/gnome/shell/extensions/extension.js';
import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import * as MessageTray from 'resource:///org/gnome/shell/ui/messageTray.js';

const wait = ms => new Promise(r => GLib.timeout_add(GLib.PRIORITY_DEFAULT, ms, () => { r(); return GLib.SOURCE_REMOVE; }));
const log = s => console.log('LINKTEST ' + s);
const check = (ok, what) => log((ok ? 'ok   ' : 'FAIL ') + what);

export default class Driver extends Extension {
    enable() { this._run().catch(e => log('FAIL ' + e + ' ' + e.stack)); }
    disable() {}
    async _until(f) {
        for (let i = 0; i < 300; i++) { const v = f(); if (v) return v; await wait(100); }
        throw new Error('timed out');
    }
    async _run() {
        await wait(5000);
        Main.overview.hide();
        const s = new Gio.Settings({schema_id: 'org.gnome.desktop.notifications'});
        s.set_boolean('show-banners', false);
        await wait(1000);
        const x = Main.panel.statusArea['ammonite-link'].link;
        log('ready');
        const n = await this._until(() => x._prompt?.n);
        check(n.urgency === MessageTray.Urgency.CRITICAL, 'notification is critical');
        check(n.actions.map(a => a.label).join('|') === 'Decline|Block This Device', 'notification actions');
        check(n.body.includes('power button') && n.body.includes('Clipboard') && n.body.includes('Alpha'), 'notification content: ' + n.title);
        await this._until(() => Main.messageTray._notification === n);
        check(true, 'banner shown during Do Not Disturb');
        await wait(1500);
        const out = GLib.getenv('LINKTEST_SHOT');
        if (out) {
            const f = Gio.File.new_for_path(out).replace(null, false, Gio.FileCreateFlags.NONE, null);
            await new Promise(r => new Shell.Screenshot().screenshot(false, f, (o, res) => {
                try { o.screenshot_finish(res); } catch (e) { log('note ' + e); }
                f.close(null); r();
            }));
        }
        n.actions[0].activate();
        log('declined');
    }
}
