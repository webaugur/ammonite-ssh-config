# How Chain Link Turns a Group of Linux Machines into One Desktop

> No one ever stopped to turn the desktop into an actual desktop. Just a junk drawer filled with sharp tools and glue.

Linux already had everything I needed to connect my computers. Avahi could announce a machine on the network. OpenSSH could log in with keys and certificates. Wake-on-LAN could wake a sleeping computer. Lan Mouse could share a mouse and keyboard. Each piece worked, and I was the one who had to put them together, again, for every machine.

The simple things are what is missing. I want to sit down at Tower5810, see Thumper in a list, press Thumper's power button once, and then open a terminal on it without typing a password. Thumper is the kind of machine that may end up with only a screen attached, no keyboard and no mouse. That had to work too.

Chain Link does this. It is part of Ammonite OS, which is based on Ubuntu 26.04, and the package is still called `ammonite-link`. It started with a smaller question: could I share a clipboard over Lan Mouse? I built it on top of the SSH key manager I already had, rather than starting over and rewriting the code that handles private keys. This article describes version 0.5.5-1.

## Finding the other machines

Each machine runs a user service, `ammonite-linkd`. It starts at boot, whether or not anyone logs in to a desktop. The service uses Avahi to announce `_ammonite-link._tcp`, normally on TCP port 47820. If that port is taken, it picks another one. The announcement lasts only as long as the service is running and sharing is on.

The announcement says which machine it is and what it can share. Finding a machine doesn't give it any access. Discovery only fills in the list.

Chain Link also lists SSH servers announced through Avahi, machines already in `~/.ssh/config`, and machines you add by hand. Scanning the whole private subnet for SSH happens only if you click **Scan Network**.

![Chain Link app](screenshots/article/chain-link-app.png)
*The Chain Link Hosts page in an isolated test session, with one paired machine, a saved SSH host, and two machines found on the network.*

## Pairing with the power button

To pair, choose the other machine and start pairing. That machine accepts pairing requests only from the local network. Both computers perform an X25519 key exchange and derive the same six-digit code from it. The requesting computer commits to its random value before revealing it, which makes it much harder for someone in the middle to arrange matching codes. The press proves that someone is standing at the other computer. Comparing the two codes proves that it is talking to yours.

You have 30 seconds to press the other computer's power button. If you don't, the request expires. You can also decline or cancel from either computer. A machine shows only one pairing prompt at a time, and repeated requests are rate-limited.

Before the prompt appears, a small privileged helper takes exclusive control of every dedicated power-button input device, using Linux's EVIOCGRAB. It also takes a logind inhibitor. Thumper reports two power-button devices, so taking only one would not be enough. The helper keeps control until the button is released, plus 750 milliseconds to catch a duplicate event from the other device. If it can't take all of them, it refuses button pairing. It never grabs a keyboard that happens to have a power key. If the helper crashes, the kernel releases the devices.

The prompt then goes everywhere at once:

- A critical desktop notification, which shows even during Do Not Disturb, with a 3-pixel red border.
- The GDM graphical login screen, when nobody is logged in. The helper sends that notification as the login screen's own user. The login screen shows a standard notification without the red border.
- The text console and virtual terminals waiting at a text login.
- `wall`, which sends it to every logged-in terminal.
- The system journal.

If the desktop is locked, the same read-only prompt appears over the lock screen. On a screen-only machine, all you have to do is compare the code and tap the power button. There is nothing you need to click.

![Red-bordered pairing prompt](screenshots/article/chain-link-pairing.png)
*A pairing prompt in the test session: a critical notification and a persistent message, both outlined in red.*

## From pairing to an SSH login

![Chain Link flow chart](screenshots/article/chain-link-flow.png)
*The Chain Link process, including refused requests, declines, timeouts, and failed setup.*

After the button press, the two computers exchange public keys over the encrypted channel: SSH host keys, user keys, certificate authority keys, and the names and addresses of each machine. If a machine doesn't have an SSH user key yet, Chain Link generates one. Private SSH keys stay on their own machines.

Each machine has its own SSH certificate authorities, one for users and one for its host identity. Their private keys are owned by root in **/etc/ammonite-link/ca**. Each computer signs certificates for the other, so the connection works in both directions.

It issues two user certificates. The bootstrap certificate lasts five minutes and is pinned to the other computer's LAN address. The regular certificate lasts 24 hours. In the current version, both are sent during pairing, but Chain Link installs and uses the 24-hour certificate directly. The five-minute certificate is generated and exchanged; it isn't a separate step that SSH goes through afterward.

Both sides confirm that they stored the pairing. If something fails before that, both remove the incomplete pairing, and you can try again.

## One machine, whatever name you use

Thumper is known by several names: `thumper`, `Thumper.local`, `10.0.0.30`, and any alias I added myself. Chain Link keeps one list of those names and addresses. The same list goes into the host certificate, the SSH configuration, and the trusted certificate authority entry in `known_hosts`. In `ammonite-link ctl hosts`, that machine appears once.

The client trusts the host certificate authority it received during pairing, not an IP address. Regular certificates have no source-address restriction by default, so I can connect over a VPN. If I want to restrict a particular machine to its known IP addresses, I can turn that on:

```sh
ammonite-link ctl ssh-restrict HOST on
```

That option is off by default.

The daemon renews certificates automatically before they expire, starting when a user certificate has six hours or less left. It also checks for address changes every 30 seconds. Unpairing or revoking a machine removes its authorization and adds its key to OpenSSH's key revocation list, so a certificate that hasn't expired stops working too.

After Chain Link verifies a login with the certificate, it disables SSH password and keyboard-interactive authentication on that machine. OpenSSH checks the new configuration before the change is applied. If something goes wrong, `ammonite-link ctl ssh-passwords on` restores password authentication.

From Tower5810, `thumper`, **Thumper**, `thumper.local`, and `10.0.0.30` all logged in to Thumper with the Chain Link certificate and no password.

## Wake and power down from the top panel

The **Chain Link** menu in the top panel replaces the old Wake menu. It opens the Chain Link app and lists every configured machine, paired or not, along with machines discovered through Avahi. Beside each name are buttons to wake the machine or power it down.

![Chain Link panel menu](screenshots/article/chain-link-menu.png)
*The Chain Link panel menu with a sample list of machines. Wake and Power Down sit beside each machine; Power Down is disabled for unpaired machines.*

Wake sends Wake-on-LAN packets and checks in the background, waiting longer between attempts. The program stays usable while the machine starts, and a notification reports the result. Wake works for an unpaired machine as long as its network hardware address is known.

Power down asks for confirmation first. Chain Link then connects with the SSH certificate, without allowing a password prompt, and checks the host's identity strictly. On the other machine, the privileged helper checks that the sender is still a paired machine. It can perform only one action for that request: power off. Unpairing removes that permission. There is no power-down button for the computer you are using. The list refreshes when you open the menu and otherwise stays where it is.

## A terminal profile for each machine

Terminal, the GNOME app also known as Ptyxis, has a dropdown in its new-tab menu. Chain Link adds a profile there for each paired machine with an SSH certificate, named with a link emoji: **🔗 Thumper** or **🔗 Tower5810**. Choosing it runs SSH to that machine.

![Ptyxis profile dropdown](screenshots/article/chain-link-ptyxis.png)
*The Ptyxis new-tab profile dropdown in the test session, showing sample profiles named the way Chain Link names them.*

Chain Link records which profiles it created and changes or removes only those. My own profiles stay as they are, and my default profile doesn't change. When I unpair a machine, its profile goes away. Profiles update within about three seconds, without restarting Terminal. `ammonite-link ctl ptyxis off` turns this off.

## Sharing the mouse, keyboard, and clipboard

If you enable mouse and keyboard sharing when pairing, Chain Link configures Lan Mouse between the two machines. The computer that started the pairing controls the other. Push the pointer past the chosen screen edge and it moves to the other computer. Lan Mouse sends the input over an encrypted connection, and the receiving machine injects it through the Linux kernel's uinput interface. A small separate broker handles that interface, so ordinary users don't get direct access to it.

Clipboard sharing is separate from Lan Mouse. Chain Link's own encrypted channel carries copied text and images, and the clipboard follows when the pointer moves to the other computer and back. Text marked as sensitive by a password manager is skipped. Super+Shift+V opens the local clipboard history. Audio and screen sharing are not implemented yet.

## What broke on January 1

Using this between Tower5810 and Thumper on January 1 found several things the tests hadn't.

**The pairing prompt didn't appear.** Requests from Tower reached Thumper, and the power-button helper started, but Thumper's GNOME desktop showed nothing and the daemon logged nothing. I added logging for incoming requests. The extension could also attach to the daemon before the daemon had registered its objects; it now retries for up to ten seconds. I then made every request go to all of the prompt channels ([#119](https://github.com/webaugur/ammonite/issues/119)).

**Half a pairing.** The power-button press was accepted, but pairing failed afterward while writing to `/etc`. The helper ran with `ProtectSystem=strict`, which makes `/etc` read-only. It had been given the job of writing certificate authorities and SSH settings, but no permission to write those directories. Now it can write only `/etc/ammonite-link` and `/etc/ssh/sshd_config.d`, and a failed pairing is rolled back on both machines.

**The power-off countdown.** Even though pairing accepted the power-button press, GNOME also saw it and started its 60-second countdown to powering off. The helper couldn't rely on a logind inhibitor, because GNOME handles the power button itself. In 0.5.2-1 the helper grabs all dedicated power buttons before showing the prompt and holds them through the release. I didn't establish exactly why that earlier press reached GNOME.

**SSH didn't start after a reboot.** Thumper came back up and refused connections on port 22. Chain Link's key-generation service was ordered before `ssh.socket`, which created a loop: SSH socket, Chain Link key generation, SSH key generation, `basic.target`, `sockets.target`, and back to the SSH socket. To break the loop, systemd dropped the SSH socket. Key generation is no longer ordered against the socket. The SSH services themselves now wait for it ([#123](https://github.com/webaugur/ammonite/issues/123)).

**The host certificate was missing names.** Once SSH was running, `ssh thumper` printed `Certificate invalid: name is not a listed principal`. The certificate didn't include the name I had used. Connecting by IP address worked with the certificate; `thumper` and `thumper.local` fell back to my ordinary SSH key. The machines now exchange their full list of names during pairing and renewal ([#124](https://github.com/webaugur/ammonite/issues/124)).

While preparing that change, I found that rewriting a managed SSH block deleted the comment holding the machine's MAC address, which Wake-on-LAN uses. Those comments are now preserved ([#125](https://github.com/webaugur/ammonite/issues/125)). The Terminal profiles came right after that ([#126](https://github.com/webaugur/ammonite/issues/126)). The 0.5.5-1 release passed 77 tests in an isolated environment.

## How to try it

On Ubuntu 26.04 amd64, add the signed Ammonite repository and install Chain Link on both machines:

```sh
sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://webaugur.github.io/ammonite/ammonite-archive-keyring.gpg | sudo tee /etc/apt/keyrings/ammonite-archive-keyring.gpg >/dev/null
echo "deb [arch=amd64 signed-by=/etc/apt/keyrings/ammonite-archive-keyring.gpg] https://webaugur.github.io/ammonite stable main" | sudo tee /etc/apt/sources.list.d/ammonite.list
sudo apt update
sudo apt install ammonite-link lan-mouse
```

Log out and back in so GNOME loads the extension. Open **Chain Link** from the top panel, or run `ammonite-link ctl hosts` to see the machines. Start pairing from the app or with:

```sh
ammonite-link ctl pair PEER_OR_ADDRESS
```

Compare the codes and briefly press the other machine's power button.

The source is at [github.com/webaugur/ammonite-ssh-config](https://github.com/webaugur/ammonite-ssh-config).

## Graphical applications over SSH

Automatic Wayland window forwarding with waypipe shipped in Chain Link 0.5.6-1. Open a 🔗 Terminal profile or run `ssh thumper` to a paired machine, then start a graphical Wayland application. Its window opens on the screen you are sitting at, much like `ssh -X` used to work with X11. Disable it with `ammonite-link ctl waypipe off`.

## What's next

**The following features are planned. None of them are built yet.**

- **Audio ([#83](https://github.com/webaugur/ammonite/issues/83)).** Sending audio from one paired computer to another over an encrypted connection.
- **Screen sharing ([#84](https://github.com/webaugur/ammonite/issues/84)).** Viewing another computer's screen, as an option that stays off until enabled for that computer.
- **Shared workspace ([#85](https://github.com/webaugur/ammonite/issues/85)).** Showing a paired computer as a workspace on the desktop, so switching workspaces switches to that computer.
