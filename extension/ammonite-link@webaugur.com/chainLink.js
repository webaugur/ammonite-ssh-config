import Clutter from 'gi://Clutter';
import Gio from 'gi://Gio';
import GLib from 'gi://GLib';
import Pango from 'gi://Pango';
import Shell from 'gi://Shell';
import St from 'gi://St';
import * as Dialog from 'resource:///org/gnome/shell/ui/dialog.js';
import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import * as ModalDialog from 'resource:///org/gnome/shell/ui/modalDialog.js';
import * as PanelMenu from 'resource:///org/gnome/shell/ui/panelMenu.js';
import * as PopupMenu from 'resource:///org/gnome/shell/ui/popupMenu.js';

export const CHAIN_ROLE = 'ammonite-chain-link';
const NAME = 'com.webaugur.AmmoniteLink.Daemon';
const PATH = '/com/webaugur/AmmoniteLink/Daemon';
const LINK = 'com.webaugur.AmmoniteLink.Link1';

function errorText(e) {
    const message = e?.message ?? String(e);
    return message.replace(/^GDBus\.Error:[^:]+:\s*/, '');
}

export class ChainLinkMenu {
    constructor() {
        this._cancel = new Gio.Cancellable();
        this._dialog = null;
        this._tooltip = null;
        this._last = null;
        this._seq = 0;

        const indicator = new PanelMenu.Button(0.5, 'Chain Link', false);
        this.indicator = indicator;
        const panel = new St.BoxLayout({style_class: 'panel-status-menu-box'});
        panel.add_child(new St.Icon({
            icon_name: 'network-workgroup-symbolic',
            style_class: 'system-status-icon',
        }));
        panel.add_child(new St.Label({text: 'Chain Link', y_align: Clutter.ActorAlign.CENTER}));
        indicator.add_child(panel);

        const menu = indicator.menu;
        this._buildContent(menu);
        this._powerItem = null;
        this._powerMenu = null;
        this._powerWatch = 0;
        this._sub = Gio.DBus.session.signal_subscribe(NAME, LINK, 'MenuResult', PATH, null,
            Gio.DBusSignalFlags.NONE, (_c, _s, _p, _i, _n, v) => {
                Main.notify('Chain Link', v.deepUnpack()[0]);
            });
        const sync = () => {
            const locked = !!Main.sessionMode.isLocked;
            indicator.visible = !locked;
            if (locked) {
                this._hideTooltip();
                this._dialog?.close();
            }
        };
        this._mode = Main.sessionMode.connect('updated', sync);
        Main.panel.addToStatusArea(CHAIN_ROLE, indicator);
        this._installLegacyWake();
        // Put Chain Link at the top of the Ammonite power menu when that menu exists;
        // otherwise keep the separate panel indicator.
        this._dockTries = 0;
        this._dockIntoPowerMenu();
        sync();
    }

    _buildContent(menu) {
        this._menu = menu;
        menu.box.add_style_class_name('chain-link-menu');
        menu.addAction('Open Chain Link', () => {
            this._closeMenus();
            this._openApp();
        });
        menu.addMenuItem(new PopupMenu.PopupSeparatorMenuItem());
        this._list = new PopupMenu.PopupMenuSection();
        const holder = new PopupMenu.PopupMenuSection();
        const scroll = new St.ScrollView({
            style_class: 'ammonite-link-scroll',
            hscrollbar_policy: St.PolicyType.NEVER,
            vscrollbar_policy: St.PolicyType.AUTOMATIC,
            overlay_scrollbars: true,
            x_expand: true,
        });
        scroll.set_child(this._list.actor);
        holder.actor.add_child(scroll);
        menu.addMenuItem(holder);
        this._last = null;
        this._renderMessage('Loading machines…');

        // Refresh only when the user opens the menu, so rows never move by themselves.
        menu.connect('open-state-changed', (_m, open) => {
            if (open)
                this.refresh();
            else
                this._hideTooltip();
        });
    }

    _closeMenus() {
        this._menu.close();
        this._powerMenu?.close();
    }

    _dockIntoPowerMenu() {
        const power = Main.panel.statusArea?.['top-menubar-power'];
        if (!power?.menu) {
            // The top-menubar extension may enable after this one.
            if (this._dockTries++ < 30)
                this._powerWatch = GLib.timeout_add_seconds(GLib.PRIORITY_DEFAULT, 1, () => {
                    this._powerWatch = 0;
                    this._dockIntoPowerMenu();
                    return GLib.SOURCE_REMOVE;
                });
            return;
        }
        this._powerMenu = power.menu;
        this.indicator.container.hide();
        this._installPowerItem();
        // The power menu rebuilds its items every time it opens.
        this._powerOpenId = power.menu.connect('open-state-changed', (_m, open) => {
            if (open)
                this._installPowerItem();
        });
    }

    _installPowerItem() {
        const menu = this._powerMenu;
        if (!menu)
            return;
        if (this._powerItem && menu._getMenuItems().includes(this._powerItem)) {
            if (menu._getMenuItems()[0] !== this._powerItem)
                menu.moveMenuItem(this._powerItem, 0);
            return;
        }
        const item = new PopupMenu.PopupSubMenuMenuItem('Chain Link', true);
        item.icon.icon_name = 'network-workgroup-symbolic';
        item.menu.actor.add_style_class_name('chain-link-menu');
        this._powerItem = item;
        this._buildContent(item.menu);
        item.menu.connect('open-state-changed', (_m, open) => {
            if (open)
                this.refresh();
        });
        menu.addMenuItem(item, 0);
    }


    _installLegacyWake() {
        const proto = PopupMenu.PopupMenuBase.prototype;
        const original = proto.addMenuItem;
        const hidden = new Set();
        const hide = (menu, item) => {
            const power = Main.panel.statusArea?.['top-menubar-power'];
            if (power?.menu === menu && item?.isFlyoutItem && item.label?.text === 'Wake') {
                item.visible = false;
                hidden.add(item);
                item.connect('destroy', () => hidden.delete(item));
            }
        };
        const hideExisting = () => {
            const menu = Main.panel.statusArea?.['top-menubar-power']?.menu;
            if (menu)
                for (const item of menu._getMenuItems())
                    if (!hidden.has(item))
                        hide(menu, item);
        };
        const wrapped = function (item, ...args) {
            const result = original.call(this, item, ...args);
            hide(this, item);
            return result;
        };
        proto.addMenuItem = wrapped;
        hideExisting();
        const panelProto = Object.prototype.hasOwnProperty.call(Main.panel, 'addToStatusArea');
        const originalAdd = Main.panel.addToStatusArea;
        const added = function (...args) {
            const result = originalAdd.apply(this, args);
            if (args[0] === 'top-menubar-power')
                hideExisting();
            return result;
        };
        Main.panel.addToStatusArea = added;
        this._removeLegacyWake = () => {
            if (proto.addMenuItem === wrapped)
                proto.addMenuItem = original;
            if (Main.panel.addToStatusArea === added) {
                if (panelProto)
                    Main.panel.addToStatusArea = originalAdd;
                else
                    delete Main.panel.addToStatusArea;
            }
            for (const item of hidden)
                item.visible = true;
            hidden.clear();
        };
    }

    _openApp() {
        try {
            const app = Shell.AppSystem.get_default().lookup_app('com.webaugur.AmmoniteLink.desktop');
            if (app) {
                Main.overview.hide();
                app.activate();
            } else {
                Gio.Subprocess.new(['/usr/bin/ammonite-link'], Gio.SubprocessFlags.NONE);
            }
        } catch (e) {
            Main.notify('Chain Link', errorText(e));
        }
    }

    _call(op, args, done) {
        const cancel = this._cancel;
        Gio.DBus.session.call(NAME, PATH, LINK, 'Call',
            new GLib.Variant('(ss)', [op, JSON.stringify(args)]),
            new GLib.VariantType('(s)'), Gio.DBusCallFlags.NONE, 30000, cancel,
            (conn, res) => {
                if (cancel.is_cancelled())
                    return;
                let value;
                try {
                    value = JSON.parse(conn.call_finish(res).deepUnpack()[0]);
                } catch (e) {
                    done(null, errorText(e));
                    return;
                }
                done(value, null);
            });
    }

    _renderMessage(text) {
        this._list.removeAll();
        this._list.addMenuItem(new PopupMenu.PopupMenuItem(text, {reactive: false, can_focus: false}));
    }

    refresh() {
        const seq = ++this._seq;
        this._call('menu_list', {}, (machines, error) => {
            if (seq !== this._seq)
                return;
            if (error) {
                this._last = null;
                this._renderMessage('Chain Link is unavailable: ' + error);
                return;
            }
            const encoded = JSON.stringify(machines);
            if (encoded === this._last && machines.length)
                return;
            this._last = encoded;
            this._hideTooltip();
            this._list.removeAll();
            if (!machines.length) {
                this._renderMessage('No machines found');
                return;
            }
            for (const m of machines)
                this._list.addMenuItem(this._row(m));
        });
    }

    _hideTooltip() {
        if (this._tooltip) {
            Main.layoutManager.removeChrome(this._tooltip);
            this._tooltip.destroy();
            this._tooltip = null;
        }
    }

    _showTooltip(actor, text) {
        this._hideTooltip();
        if (!this._menu.isOpen && !this._powerMenu?.isOpen)
            return;
        const tip = new St.Label({text, style_class: 'chain-link-tooltip', reactive: false});
        Main.layoutManager.addTopChrome(tip);
        this._tooltip = tip;
        const [x, y] = actor.get_transformed_position();
        Main.layoutManager.uiGroup.set_child_above_sibling(tip, null);
        const [, width] = tip.get_preferred_width(-1);
        const [, height] = tip.get_preferred_height(width);
        const monitor = Main.layoutManager.primaryMonitor;
        let left = x + actor.width - width;
        let top = y + actor.height + 4;
        if (monitor) {
            left = Math.max(monitor.x + 4, Math.min(left, monitor.x + monitor.width - width - 16));
            if (top + height > monitor.y + monitor.height)
                top = y - height - 4;
        }
        tip.set_position(Math.round(left), Math.round(top));
    }

    _action(m, kind, enabled, tip, fn) {
        const icons = {wake: 'system-reboot-symbolic', poweroff: 'system-shutdown-symbolic'};
        const labels = {wake: 'Wake', poweroff: 'Power Down', pair: 'Pair'};
        const label = kind === 'terminal' ? 'Terminal on ' + m.name : labels[kind] + ' ' + m.name;
        const button = new St.Button({
            style_class: 'chain-link-action',
            accessible_name: tip ? label + ': ' + tip : label,
            reactive: enabled,
            can_focus: enabled,
            track_hover: enabled,
            y_align: Clutter.ActorAlign.CENTER,
        });
        if (kind === 'terminal') {
            // Icon only: the terminal emoji, with no words.
            button.set_child(new St.Label({
                text: '\u{1F5B3}\uFE0F',
                style_class: 'chain-link-terminal-icon',
                y_align: Clutter.ActorAlign.CENTER,
            }));
            button.add_style_class_name('chain-link-terminal');
        } else if (icons[kind]) {
            const box = new St.BoxLayout({style_class: 'chain-link-action-box'});
            box.add_child(new St.Icon({icon_name: icons[kind], icon_size: 14}));
            box.add_child(new St.Label({text: labels[kind], y_align: Clutter.ActorAlign.CENTER}));
            button.set_child(box);
        } else {
            button.set_label(labels[kind]);
        }
        if (!enabled) {
            button.add_style_class_name('chain-link-disabled');
            button.opacity = 90;
        }
        button.connect('clicked', () => {
            if (enabled && !Main.sessionMode.isLocked)
                fn();
        });
        // The wrapper receives hover events even when the button is disabled.
        const wrapper = new St.Bin({
            child: button,
            reactive: !enabled,
            track_hover: true,
            y_align: Clutter.ActorAlign.CENTER,
            x_align: Clutter.ActorAlign.END,
        });
        const hover = enabled ? button : wrapper;
        hover.connect('notify::hover', () => {
            if (hover.hover)
                this._showTooltip(wrapper, tip || label);
            else
                this._hideTooltip();
        });
        if (enabled) {
            button.connect('key-focus-in', () => this._showTooltip(wrapper, tip || label));
            button.connect('key-focus-out', () => this._hideTooltip());
        }
        return {button, wrapper};
    }

    _row(m) {
        const row = new PopupMenu.PopupBaseMenuItem({reactive: true, can_focus: false, style_class: 'chain-link-row'});
        // Only the buttons perform actions; keep the row itself visually enabled.
        row.activate = () => {};
        const text = new St.BoxLayout({
            orientation: Clutter.Orientation.VERTICAL,
            x_expand: true,
            y_align: Clutter.ActorAlign.CENTER,
        });
        const name = new St.Label({text: m.name, style_class: 'chain-link-name'});
        name.clutter_text.ellipsize = Pango.EllipsizeMode.END;
        const state = m.local ? 'This computer' : m.paired ? 'Paired' : 'Not paired';
        text.add_child(name);
        text.add_child(new St.Label({
            text: state + (!m.local && m.discovered ? ' · On the network' : ''),
            style_class: 'chain-link-state',
        }));
        row.add_child(text);
        if (m.local)
            return row;

        if (!m.paired && m.discovered && m.pair_id) {
            const pair = this._action(m, 'pair', true, 'Pair with ' + m.name,
                () => this._run('menu_pair', m, {}));
            row.pairButton = pair.button;
            row.add_child(pair.wrapper);
        }
        if (m.paired && m.terminal_profile) {
            const term = this._action(m, 'terminal', true, 'Open a terminal on ' + m.name,
                () => this._openTerminal(m));
            row.terminalButton = term.button;
            row.add_child(term.wrapper);
        }
        const wake = this._action(m, 'wake', !!m.can_wake,
            m.can_wake ? 'Wake ' + m.name + ' with Wake-on-LAN' : 'The MAC address of ' + m.name + ' is unknown.',
            () => this._run('menu_wake', m, {}));
        row.wakeButton = wake.button;
        row.add_child(wake.wrapper);

        const off = this._action(m, 'poweroff', !!m.can_poweroff,
            m.can_poweroff ? 'Power down ' + m.name : m.poweroff_reason,
            () => this._confirm(m));
        row.powerButton = off.button;
        row.add_child(off.wrapper);
        return row;
    }

    _openTerminal(m) {
        this._hideTooltip();
        this._closeMenus();
        const uuid = String(m.terminal_profile ?? '');
        if (!/^[A-Za-z0-9-]{1,64}$/.test(uuid))
            return;
        try {
            // Ptyxis has no --new-window-with-profile; a new window plus a tab
            // with the profile gives one window running that profile.
            Gio.Subprocess.new(['/usr/bin/ptyxis', '--new-window', '--tab-with-profile=' + uuid],
                Gio.SubprocessFlags.NONE);
        } catch (e) {
            Main.notify('Chain Link', errorText(e));
        }
    }

    _confirm(m) {
        this._hideTooltip();
        this._closeMenus();
        if (this._dialog)
            return;
        const dialog = new ModalDialog.ModalDialog();
        dialog.contentLayout.add_child(new Dialog.MessageDialogContent({
            title: 'Power down ' + m.name + '?',
            description: 'Unsaved work on that computer may be lost.',
        }));
        const cancel = {
            label: 'Cancel',
            action: () => dialog.close(),
            key: Clutter.KEY_Escape,
        };
        dialog.setButtons([
            cancel,
            {
                label: 'Power Down',
                action: () => {
                    dialog.close();
                    if (!Main.sessionMode.isLocked)
                        this._run('menu_poweroff', m, {confirmed: true});
                },
            },
        ]);
        dialog.setInitialKeyFocus(cancel.button);
        dialog.connect('closed', () => {
            if (this._dialog === dialog)
                this._dialog = null;
        });
        if (dialog.open())
            this._dialog = dialog;
        else
            dialog.destroy();
    }

    _run(op, m, extra) {
        this._hideTooltip();
        this._closeMenus();
        this._call(op, {host: m.id, ...extra}, (result, error) => {
            Main.notify('Chain Link', error ?? result.message);
        });
    }

    destroy() {
        this._removeLegacyWake?.();
        if (this._powerWatch)
            GLib.source_remove(this._powerWatch);
        this._powerWatch = 0;
        if (this._powerMenu) {
            try {
                if (this._powerOpenId)
                    this._powerMenu.disconnect(this._powerOpenId);
                this._powerItem?.destroy();
            } catch (_e) {}
        }
        this._powerMenu = null;
        this._powerItem = null;
        this._cancel.cancel();
        Main.sessionMode.disconnect(this._mode);
        Gio.DBus.session.signal_unsubscribe(this._sub);
        this._hideTooltip();
        this._dialog?.close();
        this._dialog = null;
        this.indicator.destroy();
    }
}
