// Test-only extension loaded beside ammonite-link in a headless shell.
import Gio from 'gi://Gio';
import GLib from 'gi://GLib';
import Meta from 'gi://Meta';
import Shell from 'gi://Shell';
import St from 'gi://St';
import {Extension} from 'resource:///org/gnome/shell/extensions/extension.js';
import * as Main from 'resource:///org/gnome/shell/ui/main.js';

const PNG = 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==';
const wait = ms => new Promise(r => GLib.timeout_add(GLib.PRIORITY_DEFAULT, ms, () => { r(); return GLib.SOURCE_REMOVE; }));
const log = s => console.log('LINKTEST ' + s);
const check = (ok, what) => log((ok ? 'ok   ' : 'FAIL ') + what);

function list() {
    return new Promise((res, rej) => Gio.DBus.session.call('com.webaugur.AmmoniteLink.Daemon',
        '/com/webaugur/AmmoniteLink/Daemon', 'com.webaugur.AmmoniteLink.Clipboard1', 'List',
        new GLib.Variant('(su)', ['', 50]), null, 0, 5000, null, (c, r) => {
            try { res(JSON.parse(c.call_finish(r).deepUnpack()[0])); } catch (e) { rej(e); }
        }));
}

export default class Driver extends Extension {
    enable() {
        this._run().catch(e => log('FAIL ' + e + ' ' + e.stack)).finally(() => log('done'));
    }
    disable() {}

    async _run() {
        await wait(6000);
        Main.overview.hide();
        await wait(1000);
        const ind = Main.panel.statusArea['ammonite-link'];
        check(!!ind, 'panel indicator present');
        const x = ind.link;
        const cb = St.Clipboard.get_default();
        const C = St.ClipboardType.CLIPBOARD;
        cb.set_text(C, 'alpha one'); await wait(700);
        cb.set_text(C, 'bravo two'); await wait(700);
        cb.set_content(C, 'image/png', new GLib.Bytes(GLib.base64_decode(PNG))); await wait(700);
        const sel = global.display.get_selection();
        sel.set_owner(Meta.SelectionType.SELECTION_CLIPBOARD,
            Meta.SelectionSourceMemory.new('x-kde-passwordManagerHint', new GLib.Bytes(new TextEncoder().encode('secret'))));
        await wait(500);
        cb.set_text(St.ClipboardType.PRIMARY, 'primary text'); await wait(500);
        let l = await list();
        check(l.length === 3, 'three entries recorded, got ' + JSON.stringify(l.map(e => e.preview)));
        check(l[0]?.mime === 'image/png', 'image recorded');

        ind.menu.open(); await wait(1000);
        let rows = x._list._getMenuItems();
        check(rows.length === 3 && !!rows[0].pinButton, 'menu shows three rows');
        const out = GLib.getenv('LINKTEST_SHOT');
        if (out) {
            const s = Gio.File.new_for_path(out).replace(null, false, Gio.FileCreateFlags.NONE, null);
            await new Promise(r => new Shell.Screenshot().screenshot(false, s, (o, res) => {
                try { o.screenshot_finish(res); } catch (e) { log('note screenshot: ' + e); }
                s.close(null); r();
            }));
        }
        rows[2].pinButton.emit('clicked', 1); await wait(700);
        l = await list();
        check(l[0].pinned && l[0].preview === 'alpha one', 'pin works');
        check(ind.menu.isOpen, 'menu stays open after pin');
        x._search.text = 'bravo'; await wait(900);
        check(x._entries.length === 1 && x._entries[0].preview === 'bravo two', 'search filters');
        x._list._getMenuItems()[0].activate(null); await wait(900);
        const now = await new Promise(r => cb.get_text(C, (_c, t) => r(t)));
        check(now === 'bravo two', 'choosing a row restores the clipboard');
        check(!ind.menu.isOpen, 'menu closes after choosing');
        ind.menu.open(); await wait(900);
        x._list._getMenuItems()[1].deleteButton.emit('clicked', 1); await wait(700);
        check((await list()).length === 2, 'delete works');
        x._pause.toggle(); await wait(700);
        cb.set_text(C, 'while paused'); await wait(700);
        check((await list()).length === 2, 'pause works');
        x._pause.toggle(); await wait(700);
        x._clear.activate(null); await wait(700);
        l = await list();
        check(l.length === 1 && l[0].pinned, 'clear keeps pinned');
    }
}
