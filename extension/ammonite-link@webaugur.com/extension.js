import Clutter from 'gi://Clutter';
import Gio from 'gi://Gio';
import GLib from 'gi://GLib';
import Meta from 'gi://Meta';
import Pango from 'gi://Pango';
import Shell from 'gi://Shell';
import St from 'gi://St';
import {Extension} from 'resource:///org/gnome/shell/extensions/extension.js';
import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import * as MessageTray from 'resource:///org/gnome/shell/ui/messageTray.js';
import * as MessageList from 'resource:///org/gnome/shell/ui/messageList.js';
import {ChainLinkMenu} from './chainLink.js';
import * as PanelMenu from 'resource:///org/gnome/shell/ui/panelMenu.js';
import * as PopupMenu from 'resource:///org/gnome/shell/ui/popupMenu.js';

const NAME = 'com.webaugur.AmmoniteLink.Daemon';
const PATH = '/com/webaugur/AmmoniteLink/Daemon';
const IFACE = 'com.webaugur.AmmoniteLink.Clipboard1';
const LINK = 'com.webaugur.AmmoniteLink.Link1';
const PRIMARY_MARK = 'application/x-ammonite-link-primary';
const ROLE = 'ammonite-link';
const MAX_TEXT = 1024 * 1024;
const MAX_IMAGE = 10 * 1024 * 1024;
const TEXT_TYPES = ['text/plain;charset=utf-8', 'UTF8_STRING', 'text/plain'];
const IMAGE_TYPES = ['image/png', 'image/jpeg'];

function sensitive(types) {
    return types.some(t => {
        t = t.toLowerCase();
        return t.includes('passwordmanager') || t.includes('concealed') ||
            ['org.nspasteboard.transienttype', 'application/x-keepassxc',
                'excludeclipboardcontentfrommonitorprocessing', 'clipboard viewer ignore',
                'application/x-password'].includes(t.split(';')[0]);
    });
}

export default class AmmoniteLinkExtension extends Extension {
    enable() {
        this._settings = this.getSettings();
        this._cancel = new Gio.Cancellable();
        this._selection = global.display.get_selection();
        this._clipboard = St.Clipboard.get_default();
        this._generation = 0;
        this._timers = {};
        this._entries = [];
        this._build();
        this._chain = new ChainLinkMenu();
        this._installPromptStyles();
        this._ownerId = this._selection.connect('owner-changed', (_s, type, source) => this._ownerChanged(type, source));
        this._signalId = Gio.DBus.session.signal_subscribe(NAME, IFACE, 'Changed', PATH, null,
            Gio.DBusSignalFlags.NONE, () => {
                // Keep rows still while the menu is open; our own actions refresh explicitly.
                if (!this._indicator.menu.isOpen)
                    this._refresh();
            });
        Main.wm.addKeybinding('toggle-clipboard', this._settings, Meta.KeyBindingFlags.IGNORE_AUTOREPEAT,
            Shell.ActionMode.NORMAL | Shell.ActionMode.OVERVIEW | Shell.ActionMode.POPUP,
            () => this._indicator.menu.toggle());
        this._refresh();
        this._prompt = null;
        this._subs = [
            Gio.DBus.session.signal_subscribe(NAME, LINK, 'Prompt', PATH, null, Gio.DBusSignalFlags.NONE,
                (_c, _s, _p, _i, _n, v) => this._showPrompt(JSON.parse(v.deepUnpack()[0]))),
            Gio.DBus.session.signal_subscribe(NAME, LINK, 'PromptDone', PATH, null, Gio.DBusSignalFlags.NONE,
                (_c, _s, _p, _i, _n, v) => this._dropPrompt(v.deepUnpack()[0])),
            Gio.DBus.session.signal_subscribe(NAME, IFACE, 'Received', PATH, null, Gio.DBusSignalFlags.NONE,
                (_c, _s, _p, _i, _n, v) => this._use({id: v.deepUnpack()[0]})),
        ];
        this._watch = Gio.bus_watch_name(Gio.BusType.SESSION, NAME, Gio.BusNameWatcherFlags.NONE,
            () => this._attachNotifier(0),
            () => {
                if (this._timers.attach) {
                    GLib.source_remove(this._timers.attach);
                    delete this._timers.attach;
                }
                this._dropPrompt();
            });
    }

    _attachNotifier(attempt) {
        // The daemon claims its bus name before it registers its D-Bus objects.
        this._call('AttachNotifier', new GLib.Variant('(b)', [true]), reply => {
            if (reply === null && attempt < 20)
                this._later('attach', 500, () => this._attachNotifier(attempt + 1));
        }, LINK);
    }

    _installPromptStyles() {
        const tray = Main.messageTray;
        const group = MessageList.NotificationMessageGroup.prototype;
        const hadOwn = Object.prototype.hasOwnProperty.call(tray, '_showNotification');
        const show = tray._showNotification;
        const add = group._addNotification;
        const ext = this;
        const styleBanner = function (...args) {
            const result = show.apply(this, args);
            const banner = this._banner;
            if (banner?.notification?.chainLinkPowerPrompt)
                banner.add_style_class_name('chain-link-power-prompt');
            return result;
        };
        const styleList = function (notification, ...args) {
            const result = add.call(this, notification, ...args);
            if (notification?.chainLinkPowerPrompt)
                this._notificationToMessage?.get(notification)?.add_style_class_name('chain-link-power-prompt');
            return result;
        };
        tray._showNotification = styleBanner;
        if (add)
            group._addNotification = styleList;
        this._removePromptStyles = () => {
            if (tray._showNotification === styleBanner) {
                if (hadOwn)
                    tray._showNotification = show;
                else
                    delete tray._showNotification;
            }
            if (add && group._addNotification === styleList)
                group._addNotification = add;
            ext._removePromptStyles = null;
        };
    }

    _showPrompt(p) {
        this._dropPrompt();
        const source = new MessageTray.Source({title: 'Chain Link', iconName: 'computer-symbolic'});
        Main.messageTray.add(source);
        const n = new MessageTray.Notification({
            source, title: p.title, body: p.body, useBodyMarkup: false,
            urgency: MessageTray.Urgency.CRITICAL, isTransient: false,
        });
        n.chainLinkPowerPrompt = p.method === 'button';
        const act = op => this._call('Call', new GLib.Variant('(ss)', [op, JSON.stringify({request: p.request})]), null, LINK);
        n.addAction('Decline', () => act('decline'));
        n.addAction('Block This Device', () => act('block'));
        let destroyed = false;
        n.connect('destroy', () => {
            destroyed = true;
            GLib.idle_add_once(GLib.PRIORITY_DEFAULT, () => {
                if (Main.messageTray.contains(source))
                    source.destroy();
            });
        });
        // Visible above fullscreen windows and on the lock screen; no click is needed.
        const overlay = new St.Label({
            text: p.title + '\n' + p.body,
            reactive: false,
            style_class: p.method === 'button' ? 'chain-link-power-prompt' : '',
            style: 'background-color: rgba(30, 30, 30, 0.96); color: #ffffff; ' +
                'border-radius: 12px; padding: 20px; font-size: 20px; text-align: center;',
        });
        overlay.clutter_text.line_wrap = true;
        const monitor = Main.layoutManager.primaryMonitor;
        if (monitor) {
            const width = Math.min(720, Math.max(240, monitor.width - 80));
            overlay.set_width(width);
            overlay.set_position(monitor.x + Math.round((monitor.width - width) / 2), monitor.y + Math.max(70, Math.round(monitor.height * 0.4)));
        }
        const place = () => {
            const lm = Main.layoutManager;
            const target = Main.sessionMode.isLocked ? lm.screenShieldGroup : lm.uiGroup;
            const parent = overlay.get_parent();
            if (parent === target)
                return;
            if (parent === lm.uiGroup) {
                lm.removeChrome(overlay);
            } else if (parent) {
                parent.remove_child(overlay);
            }
            if (Main.sessionMode.isLocked) {
                overlay.x_align = Clutter.ActorAlign.CENTER;
                overlay.y_align = Clutter.ActorAlign.START;
                lm.screenShieldGroup.add_child(overlay);
                lm.screenShieldGroup.set_child_above_sibling(overlay, null);
            }
            else
                lm.addTopChrome(overlay);
        };
        place();
        const modeId = Main.sessionMode.connect('updated', place);
        this._prompt = {id: p.request, n, overlay, modeId, destroyed: () => destroyed};
        source.addNotification(n);
        this._later('prompt', (p.seconds + 10) * 1000, () => this._dropPrompt(p.request));
    }

    _dropPrompt(id) {
        if (this._prompt && (!id || this._prompt.id === id)) {
            const {n, overlay, modeId, destroyed} = this._prompt;
            this._prompt = null;
            Main.sessionMode.disconnect(modeId);
            const lm = Main.layoutManager;
            if (overlay.get_parent() === lm.uiGroup)
                lm.removeChrome(overlay);
            overlay.destroy();
            if (!destroyed())
                n.destroy();
        }
    }

    disable() {
        this._dropPrompt();
        this._removePromptStyles?.();
        this._chain?.destroy();
        this._chain = null;
        Gio.bus_unwatch_name(this._watch);
        for (const id of this._subs)
            Gio.DBus.session.signal_unsubscribe(id);
        Gio.DBus.session.call(NAME, PATH, LINK, 'AttachNotifier', new GLib.Variant('(b)', [false]), null,
            Gio.DBusCallFlags.NO_AUTO_START, 2000, null, null);
        Main.wm.removeKeybinding('toggle-clipboard');
        this._cancel.cancel();
        this._selection.disconnect(this._ownerId);
        Gio.DBus.session.signal_unsubscribe(this._signalId);
        for (const id of Object.values(this._timers))
            GLib.source_remove(id);
        this._indicator.destroy();
        this._indicator = this._settings = this._selection = this._clipboard = this._cancel = null;
        this._entries = [];
    }

    _later(key, ms, fn) {
        if (this._timers[key])
            GLib.source_remove(this._timers[key]);
        this._timers[key] = GLib.timeout_add(GLib.PRIORITY_DEFAULT, ms, () => {
            delete this._timers[key];
            fn();
            return GLib.SOURCE_REMOVE;
        });
    }

    _call(method, params, done, iface = IFACE) {
        const cancel = this._cancel;
        Gio.DBus.session.call(NAME, PATH, iface, method, params, null, Gio.DBusCallFlags.NONE, 10000, cancel,
            (conn, res) => {
                let reply;
                try {
                    reply = conn.call_finish(res);
                } catch (e) {
                    if (!cancel.is_cancelled()) {
                        console.warn('ammonite-link: ' + method + ': ' + e.message);
                        done?.(null);
                    }
                    return;
                }
                if (!cancel.is_cancelled())
                    done?.(reply);
            });
    }

    _ignoredApp() {
        const w = global.display.focus_window;
        if (!w)
            return false;
        const ids = [w.get_wm_class(), w.get_gtk_application_id(), w.get_sandboxed_app_id ? w.get_sandboxed_app_id() : null]
            .filter(Boolean).map(s => s.toLowerCase());
        return this._settings.get_strv('ignored-apps').some(a => a && ids.some(i => i.includes(a.toLowerCase())));
    }

    _ownerChanged(type, source) {
        if (Main.sessionMode.isLocked)
            return;
        if (!source)
            return;
        if (type === Meta.SelectionType.SELECTION_CLIPBOARD) {
            this._capture(type, St.ClipboardType.CLIPBOARD, this._ignoredApp());
        } else if (type === Meta.SelectionType.SELECTION_PRIMARY && this._settings.get_boolean('watch-primary')) {
            const ignored = this._ignoredApp();
            this._later('primary', 1000, () => this._capture(type, St.ClipboardType.PRIMARY, ignored));
        }
    }

    _capture(type, stType, ignored) {
        if (ignored)
            return;
        const offered = this._selection.get_mimetypes(type) ?? [];
        if (sensitive(offered))
            return;
        const cancel = this._cancel;
        const send = (mime, bytes) => {
            if (cancel.is_cancelled() || !bytes || bytes.length === 0)
                return;
            const marks = stType === St.ClipboardType.PRIMARY ? [...offered, PRIMARY_MARK] : offered;
            this._call('Add', new GLib.Variant('(sayas)', [mime, bytes, marks]));
        };
        const image = IMAGE_TYPES.find(t => offered.includes(t));
        // Browsers offer an image with its address as text, so prefer the image there.
        const text = TEXT_TYPES.find(t => offered.includes(t));
        if (image && (!text || offered.includes('text/html') || offered.includes('text/x-moz-url'))) {
            this._clipboard.get_content(stType, image, (_c, b) => {
                if (b && b.get_size() <= MAX_IMAGE)
                    send(image, b.toArray());
            });
        } else if (text) {
            this._clipboard.get_text(stType, (_c, t) => {
                if (t && t.length <= MAX_TEXT) {
                    const b = new TextEncoder().encode(t);
                    if (b.length <= MAX_TEXT)
                        send('text/plain;charset=utf-8', b);
                }
            });
        }
    }

    _build() {
        this._indicator = new PanelMenu.Button(0.5, 'Clipboard History', false);
        this._indicator.add_child(new St.Icon({icon_name: 'edit-paste-symbolic', style_class: 'system-status-icon'}));
        this._indicator.link = this;
        const menu = this._indicator.menu;
        menu.box.add_style_class_name('ammonite-link-menu');

        const searchItem = new PopupMenu.PopupBaseMenuItem({reactive: false, can_focus: false});
        this._search = new St.Entry({hint_text: 'Search clipboard', can_focus: true, x_expand: true});
        this._search.clutter_text.connect('text-changed', () => this._later('search', 150, () => this._refresh()));
        this._search.clutter_text.connect('activate', () => {
            if (this._entries.length) {
                this._use(this._entries[0]);
                menu.close();
            }
        });
        searchItem.add_child(this._search);
        menu.addMenuItem(searchItem);

        this._list = new PopupMenu.PopupMenuSection();
        const holder = new PopupMenu.PopupMenuSection();
        this._scroll = new St.ScrollView({
            style_class: 'ammonite-link-scroll',
            hscrollbar_policy: St.PolicyType.NEVER,
            vscrollbar_policy: St.PolicyType.AUTOMATIC,
            overlay_scrollbars: true,
            x_expand: true,
        });
        this._scroll.set_child(this._list.actor);
        holder.actor.add_child(this._scroll);
        menu.addMenuItem(holder);

        menu.addMenuItem(new PopupMenu.PopupSeparatorMenuItem());
        this._pause = new PopupMenu.PopupSwitchMenuItem('Pause History', false);
        this._pause.connect('toggled', (_i, on) => this._act('SetPaused', new GLib.Variant('(b)', [on])));
        menu.addMenuItem(this._pause);
        this._clear = menu.addAction('Clear History', () => this._act('Clear', null));

        menu.connect('open-state-changed', (_m, open) => {
            if (open) {
                this._refresh();
                this._later('focus', 50, () => this._search.grab_key_focus());
            } else {
                this._search.text = '';
            }
        });
        Main.panel.addToStatusArea(ROLE, this._indicator);
    }

    _act(method, params) {
        this._call(method, params, () => this._refresh());
    }

    _use(entry) {
        this._call('Get', new GLib.Variant('(s)', [entry.id]), reply => {
            if (!reply)
                return;
            const mime = reply.get_child_value(0).get_string()[0];
            const bytes = reply.get_child_value(1).get_data_as_bytes();
            if (mime.startsWith('image/'))
                this._clipboard.set_content(St.ClipboardType.CLIPBOARD, mime, bytes);
            else
                this._clipboard.set_text(St.ClipboardType.CLIPBOARD, new TextDecoder().decode(bytes.toArray()));
        });
    }

    _refresh() {
        const gen = ++this._generation;
        this._call('List', new GLib.Variant('(su)', [this._search.text, 50]), reply => {
            if (gen !== this._generation)
                return;
            this._list.removeAll();
            this._pause.setSensitive(!!reply);
            this._clear.setSensitive(!!reply);
            if (!reply) {
                this._entries = [];
                this._message('Chain Link is not running');
                return;
            }
            const [json, paused] = reply.deepUnpack();
            this._entries = JSON.parse(json);
            this._pause.setToggleState(paused);
            if (!this._entries.length)
                this._message(this._search.text ? 'No matches' : 'Clipboard history is empty');
            for (const e of this._entries)
                this._list.addMenuItem(this._row(e));
        });
    }

    _message(text) {
        this._list.addMenuItem(new PopupMenu.PopupMenuItem(text, {reactive: false, can_focus: false}));
    }

    _button(icon, label, fn) {
        const b = new St.Button({
            style_class: 'ammonite-link-action', accessible_name: label, can_focus: true,
            child: new St.Icon({icon_name: icon, style_class: 'system-status-icon'}),
        });
        b.connect('clicked', fn);
        return b;
    }

    _row(e) {
        const item = new PopupMenu.PopupBaseMenuItem();
        if (e.mime.startsWith('image/')) {
            item.add_child(new St.Icon({
                gicon: new Gio.FileIcon({file: Gio.File.new_for_path(e.path)}),
                fallback_icon_name: 'image-x-generic-symbolic', icon_size: 48,
            }));
        }
        const label = new St.Label({text: e.preview, x_expand: true, y_align: Clutter.ActorAlign.CENTER});
        label.clutter_text.ellipsize = Pango.EllipsizeMode.END;
        item.add_child(label);
        item.label_actor = label;
        item.pinButton = this._button(e.pinned ? 'starred-symbolic' : 'non-starred-symbolic',
            e.pinned ? 'Unpin' : 'Pin',
            () => this._act('SetPinned', new GLib.Variant('(sb)', [e.id, !e.pinned])));
        item.deleteButton = this._button('window-close-symbolic', 'Delete',
            () => this._act('Delete', new GLib.Variant('(s)', [e.id])));
        item.add_child(item.pinButton);
        item.add_child(item.deleteButton);
        item.connect('activate', () => {
            this._use(e);
            this._indicator.menu.close();
        });
        return item;
    }
}
