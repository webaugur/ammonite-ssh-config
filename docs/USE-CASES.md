# Chain Link: use cases

Written 2027-01-01 against ammonite-link 0.4.2-1 (048a0b7), for David to edit.
David's verdict on the current app: it is almost completely unusable by someone
who knows what they are doing. This document starts from what people are trying
to do. [DESIGN.md](DESIGN.md) describes the internals; where the two disagree,
the 2027-01-01 decisions below are newer.

## Decisions and open points

**David's decisions (2027-01-01):**

1. If the remote machine has no SSH keys, Link generates them during pairing.
2. SSH linking is mutual. Both machines share their public keys and authorize
   each other.
3. A pairing accepted with the physical power button grants SSH, only from that
   peer's IP addresses. Each side adds the other's public key to
   `authorized_keys` with `from="<peer IP>"`, listing IPv4 and any link-local or
   ULA IPv6 addresses in use.
4. Duplicate entries for one machine, such as its IP, hostname, `.local` name,
   or an SSH-config entry plus a Link peer, are detected by host key or
   fingerprint. They are pruned automatically or offered as a merge into one
   host with several addresses.
5. Once a machine has at least one working Link SSH key, it disables SSH
   password authentication. The package ships an `sshd_config.d` drop-in with
   `PasswordAuthentication no` and `KbdInteractiveAuthentication no`, applied
   only after a successful key login from a linked peer has been verified.
   Console login remains, and there is a documented way back.

**2027-01-01 refinement & 0.5.0-1 status:** Day-to-day SSH uses short-lived (24h) per-machine CA certificates with no `source-address` by default so linked machines remain reachable over VPN. IP restriction is an optional per-host toggle (`Restrict to this computer's addresses` / `ammonite-link ctl ssh-restrict HOST on|off`, off by default). Pairing and power-button bootstrap certs (5m) remain LAN-only and IP-pinned. Implemented in 0.5.0-1 along with non-blocking Wake-on-LAN (#114).

**Earlier decisions that still stand:** a power-button press accepts pairing
with no further confirmation; any LAN machine may start a request; Link is
enabled by default, including on Live and headless machines; input is injected
through the kernel; doclog provides host search.

The new rules replace the 2026-12-29 rule that power-button pairing grants
sharing only. This document reads the new default as mutual terminal access
limited by source IP. Link can still offer two levels per computer: **Full
terminal** and **Sharing only**, the latter using the current restricted key
with a forced command.

**Details still open:**

- Whether PIN pairing, used when there is no power button, also grants SSH.
  Until decided, assume it grants sharing only.
- Allow either side to reduce a particular computer to **Sharing only**, for
  example a laptop that should not have a terminal on Tower.

## Personas

| Persona | Situation | Needs |
|---|---|---|
| Expert homelab admin (David) | Tower desktop is the main workstation. Thumper is a mostly headless GPU server running an LLM. The clock Pi only runs SSH. Several laptops come and go. | One entry per machine, control and SSH in either direction, a CLI that can do everything the GUI does, clear reasons when something fails. |
| Non-technical household member | A household laptop and a desktop on the same network. Doesn't know what SSH, a key or an IP address is. | Names of computers, plain actions such as "Use my mouse on this computer", and no decisions about transport or keys. |
| Live USB user | Boots Ammonite from USB on a spare or broken machine, possibly with no keyboard or mouse, and wants to use it from a laptop. | The machine appears on the laptop as soon as it boots. It is clear whether the connection remains after shutdown. |
| Headless box | No screen that anyone looks at, no keyboard, no mouse. Only power, network and a power button. | Ready to pair from first boot without anyone logging in. Everything can be configured from the other computer. |

## Use cases

### 1. Pair a desktop with a new headless server

- **Goal:** Use Thumper from Tower.
- **Start:** David is at Tower with its keyboard, mouse and monitors. Thumper
  has just booted a fresh install. It is on the same LAN and has nothing
  attached.
- **Ideal flow:**
  1. Open Chain Link on Tower. Nearby computers are already listed.
  2. Click **Thumper**, then **Connect**. The dialog says: "Tap Thumper's power
     button briefly. Code 123 456."
  3. Tap the power button.
  4. Thumper's page opens: "Connected. You can open a terminal on Thumper, and
     it can connect back to Tower."
- **Today:** Thumper is ready from first boot: `ammonite-linkd` runs under
  `default.target`, and the primary account lingers (`daemon/src/firstboot.rs`,
  DESIGN §18). On Tower, the **Hosts** tab has **Discover**, **Scan Network**,
  **Add Host…** and **Pair by Address…**. A discovered peer appears as
  "Chain Link · Not paired" with **Pair…**. The dialog asks the user to tick
  **Mouse and keyboard**, **Clipboard**, **Audio (coming soon)**,
  **Screen (coming soon)** and **Remote workspace (coming soon)**. The code is
  shown with "Check that Thumper shows this code, then press its power button
  within 30 seconds." A headless Thumper writes the code only to
  `/dev/console`, logged-in terminals and the journal. Success is a toast,
  "Paired with …" (`src/ui_link.rs`).
- **Gap:** Several similar actions, with no explanation of the difference
  between pairing and adding a host. The user chooses features before
  connecting and is asked to compare a code with a machine that has no visible
  screen. Thirty seconds can be short when the server is in another room.
  Nothing says to tap rather than hold the button. After pairing, there is no
  next step.
- **Change:** One **Add computer** action. Start with sensible defaults and put
  options afterwards. On a headless peer, say "Thumper has no active screen.
  Tap its power button briefly if you started this request." Then run a
  readiness check and show what works. Keep the power button as the way to
  accept. Consider a longer wait, and offer **Try again** with the time left in
  any cooldown.
- **After installation:** On 2026-12-29, David couldn't find the app until apt
  finished and he logged in again. The desktop file
  `data/com.webaugur.AmmoniteLink.desktop` describes it as "Host and SSH Key
  Manager", and its keywords are mostly about SSH and keys. Make the app,
  daemon and clipboard extension available right after install, and add
  keywords for sharing, mouse, keyboard, clipboard and computers.

### 2. Control a second computer with one mouse and keyboard

- **Goal:** Move the pointer from Tower to a laptop sitting to its left, and
  later control Tower from the laptop.
- **Start:** Two computers side by side, each with a monitor. Tower has the
  keyboard and mouse.
- **Ideal flow:**
  1. Open **Linked computers**. A small layout shows this computer in the
     middle.
  2. Drag the laptop to the left of this computer. The text says: "Move past
     the left edge to use Laptop. Move back past Laptop's right edge to
     return."
  3. To reverse roles, choose **Whose mouse and keyboard?** → Laptop, or allow
     both directions.
- **Today:** The computer that starts pairing controls the other
  (`daemon/src/manager.rs`, `record`, sets `input_control = initiator`). The
  pairing checkbox says **Mouse and keyboard (control it from this computer)**.
  The edge defaults to the first free one, starting with Right (`free_edge` in
  `daemon/src/manager_input.rs`). The receiver uses
  `ammonite-link-input.service` and uinput (DESIGN §18). In the host's
  **Sharing…** dialog, the **Screen edge** dropdown appears only on the
  controller. The other side only shows "Let … control this computer".
- **Gap:** Starting from the "wrong" computer fixes the direction. Changing it
  means unpairing and pairing again from the other machine. The edge is a
  dropdown chosen after pairing, and nothing announces which way to move the
  pointer.
- **Change:** A visual layout shared by both computers. Add a role switch that
  works over the existing authenticated connection; the computer that will be
  controlled approves the new direction. Show a small indicator when the
  pointer is on another computer.

### 3. Copy on one computer and paste on another

- **Goal:** Copy a link on Tower and paste it on the laptop.
- **Start:** Paired computers. The user is at Tower.
- **Ideal flow:** Copy, switch to the other computer, paste. Super+Shift+V shows
  history, with the source computer named.
- **Today:** **Clipboard** is on by default at pairing. `send_clip`
  (`daemon/src/manager.rs`) sends text and images to every paired peer with
  clipboard on; the clipboard also follows input between computers. Passwords
  marked by password managers are skipped. History is in the GNOME Shell
  extension under Super+Shift+V (#81). Failed sends go only to the daemon log.
- **Gap:** Copying something sends it to every shared computer, including
  servers. The user can't see who received it or why a paste failed. Files
  don't transfer. If the extension didn't load after install, the main window
  doesn't say so.
- **Change:** Keep automatic sync, but show "Clipboard shared with Laptop" and
  the last sync result on each computer's page. Offer a choice between all
  linked computers and only the computer the pointer moves to. Explain in the
  app when the extension is missing. Add file transfer later.

### 4. Open a terminal on a paired computer

- **Goal:** Run commands on Thumper from Tower, and when needed on Tower from
  Thumper.
- **Start:** David is at Tower. Thumper was just installed and may have no SSH
  keys.
- **Ideal flow:**
  1. During pairing, Link generates any missing SSH keys. The power-button
     press authorizes both machines to each other, limited to each other's IP
     addresses.
  2. On Tower, click **Open terminal** on Thumper, or run `ssh thumper`. No
     password is asked.
  3. On Thumper, `ssh tower` works the same way.
  4. Both pages show "Terminal access: works in both directions".
- **Today:** Pairing creates a separate key per pair in
  `.ssh/ammonite-link/pair-*/ssh_key` in the user's home, and
  both sides install the other's key as a restricted key (`authorized_line`,
  `daemon/src/manager.rs`). Link reads `/etc/ssh/ssh_host_ed25519_key.pub`; if
  it is missing, pairing continues without a host key. **Allow SSH shell
  access** in **Sharing…** only allows the other computer into this one, so
  David has to turn it on at the headless machine. Nothing writes a user SSH
  config entry for the pairing key, so plain `ssh thumper` uses whatever keys
  OpenSSH normally tries. Separately, **Distribute Key…** requires ticking host
  checkboxes and choosing a key, and **Regenerate and Distribute…** is the
  highlighted button. David also had to ask how to enable the SSH server on
  Thumper.
- **Why a password prompt happens:**
  - The terminal didn't offer a key the server accepts: pairing installed only
    restricted Link keys, the server has no key for this computer, or the local
    key is in a nondefault location.
  - The target is a different address or alias from the one that received the
    key.
  - A machine tried to SSH into itself. Recently, a script step meant for Tower
    was run on Thumper, which prompted for a password. David reasonably thought
    key distribution was broken.
  - A first connection to an SSH-only device needs a one-time password before
    its key can be installed. The app's **Login Password** dialog explains
    this; the terminal doesn't.
  - A changed host key is a different error, covered in use case 8.
- **Gap:** Pairing, Link keys and terminal login are disconnected. The user
  can't tell which key will be used or in which direction access works.
- **Change (David's decisions, 2027-01-01):**
  - If a machine has no SSH keys, Link generates them during pairing through a
    packaged privileged helper: missing host keys, and a user key if needed.
    Only public keys are exchanged. Make the SSH server part of the packaged
    defaults.
  - On power-button acceptance, each side adds the other's public key to
    `authorized_keys` with `from="10.0.0.113,fd12:3456::113"`, including IPv4
    and the link-local or ULA IPv6 addresses actually used.
  - Write both directions into a managed SSH include file, with every alias for
    the machine, so `ssh thumper` picks the right key and pinned host key (#89).
  - If DHCP changes an address, the daemon updates the `from=` list over the
    already-authenticated Link channel without a new prompt. If that channel
    isn't available, fall back to another power-button press. Never update the
    list from an unauthenticated discovery announcement.
  - Offer **Full terminal** and **Sharing only** under that computer's advanced
    settings.
  - Show "Terminal: works both ways". If a login needs a password, say which
    machine asked and why, and offer a fix.

**Disabling SSH passwords (David's decision, 2027-01-01):** The package ships a
drop-in for `/etc/ssh/sshd_config.d/` setting `PasswordAuthentication no` and
`KbdInteractiveAuthentication no`. Activate it on each machine only after at
least one key login from a linked peer has succeeded. Validate with `sshd -t`
before reloading sshd, and keep the existing session open during the change.
Local console login is unchanged. Document and provide a console command that
disables the drop-in and reloads sshd, and don't reapply it silently after the
user has disabled it. If the last linked computer is removed, warn the user and
show this recovery path. SSH-only devices added for the first time may still
need their own one-time password.

**Binding access to a machine:** OpenSSH `authorized_keys` cannot pin an entry
to the client's host key; it authorizes possession of the client user's private
key. `from=` limits where the key can be used from and is the easy option.

- **Now:** use `from=` with the peer's IP addresses.
- **Later (if easy):** short-lived SSH user certificates signed by the Link
  identity, using `cert-authority` in `authorized_keys` or `TrustedUserCAKeys`,
  with a separate principal per peer.
- Another option is `HostbasedAuthentication`, with the peer's host key in
  `ssh_known_hosts` and an entry in `shosts.equiv`. It is more awkward to
  manage.

### 5. Add an existing SSH-only host, such as the clock Pi

- **Goal:** Save the clock Pi and log in with a key.
- **Start:** David is at Tower. The Pi runs SSH but not Chain Link, and its
  user is `clock`, different from Tower's user.
- **Ideal flow:**
  1. Click **Add computer**. Select the Pi if it is discovered; otherwise type
     `clock@clock.local`.
  2. The app detects that it is SSH only. Confirm the host fingerprint.
  3. Enter the Pi's password once. The dialog says this is a one-time step to
     install a key.
  4. The Pi appears under **SSH hosts** as "Ready: `ssh clock`".
- **Today:** **Add Host…** asks for **Name (optional)**, **Hostname or IP
  Address**, **Port**, **User** and **MAC Address (optional)**, then only says
  "Host saved". The user defaults to the local user. To install a key, the user
  must tick that row's checkbox, click **Distribute Key…**, choose a key, and
  confirm. Otherwise the dialog says "Select one or more hosts first." Hosts
  from SSH config also appear in the same list.
- **Gap:** Saving a host doesn't make it usable. Key creation and distribution
  are separate chores.
- **Change:** Combine saving, testing and installing a key into one flow. Reuse
  an existing working key, or create one automatically. Keep bulk distribution
  and rotation under **SSH hosts** and **Keys**. If Link is later installed on
  the Pi, offer **Connect with Link** on the same entry.

### 6. See one machine once, however it is reached

- **Goal:** One entry for Thumper, reachable as `thumper`, `thumper.local` or
  `10.0.0.30`.
- **Start:** David is at Tower. SSH config defines `thumper` and
  `thumper.local`; Link paired with Thumper by IP.
- **Ideal flow:** The list shows **Thumper** once. Its details list all
  addresses and say which one is in use. Any of the names works in SSH, the CLI
  and search.
- **Today:** Tower's search export has three records: the paired host named
  `10.0.0.30`, plus `thumper` and `thumper.local` from SSH config. The list
  also mixes in the clock Pi and other SSH-only hosts. `refresh_hosts`
  (`src/ui_hosts.rs`) matches discovered hosts to saved ones only by the exact
  address and port. Pairing reuses a saved host only when address, port and user
  all match (`daemon/src/manager.rs`, `record`). Stored hosts have `aliases`
  and `addresses` fields, but pairing doesn't fill them in.
- **Gap:** The user has to guess which entry is the real one, and settings are
  split between entries.
- **Change (David's decision, 2027-01-01):** Detect duplicates by SSH host key
  or Link fingerprint. Automatically prune exact duplicates. Where entries have
  different users, keys or settings, offer **Merge into one computer**, keeping
  all addresses and aliases. Don't rewrite the user's own SSH config files;
  hide redundant imported entries and keep a way to undo a merge. Use the
  advertised computer name as the display name, and allow renaming. Mark this
  computer, or hide it, so the user doesn't try to pair with it by mistake.
  Later, ZeroTier addresses become additional addresses on the same entry
  (#90).

### 7. Control a Live USB machine from a laptop

- **Goal:** Use a newly booted Live system without plugging in a keyboard.
- **Start:** The spare machine has booted from Ammonite USB and shows the Live
  desktop on a monitor. The user is at a laptop.
- **Ideal flow:**
  1. The laptop shows **New Live computer** nearby.
  2. Click **Connect** and tap the spare machine's power button.
  3. Move the pointer to that machine. The laptop marks the connection as
     temporary.
  4. If the Live system reboots and its temporary identity is gone, the laptop
     says so and offers to connect again.
- **Today:** The Live image enables discovery and pairing by default through
  the package; no keys are baked in (#87; the earlier opt-in requirement in #88
  was superseded). Power-button acceptance and uinput work without a local
  mouse. The laptop shows the Live machine like any other peer, as "Ammonite
  Link · Not paired".
- **Gap:** Nothing distinguishes a Live machine, and several Live machines may
  have the same hostname. If the Live identity disappears, the old pairing
  remains on the laptop.
- **Change:** Advertise in discovery that the machine is a Live session, for
  display only. Show a short identifying suffix when names collide. Mark Live
  pairings on the laptop as temporary unless the Live system persists them.
  With SSH now granted by the power button, those SSH keys also last only as
  long as the Live system's temporary identity.

### 8. Reconnect after a reinstall or host key change

- **Goal:** Trust the reinstalled Thumper and get back to work.
- **Start:** David is at Tower. Thumper has been reinstalled and has a new Link
  identity and new SSH host keys.
- **Ideal flow:**
  1. Thumper's entry says "Thumper's identity has changed. This happens after a
     reinstall, but can also mean another computer is answering." Connections
     stop.
  2. Click **Reconnect**. Link asks: "Did you reinstall Thumper?"
  3. Tap Thumper's power button.
  4. The same entry keeps its name, aliases and position in the screen layout,
     and the old keys are replaced everywhere.
- **Today:** The old paired entry stays. Pairing at the same address fails with
  "Another paired host already uses this address." The user must **Unpair…**
  first. Key distribution shows **Host Key Changed** with two fingerprints and
  asks the user to verify the new one. The terminal's own `known_hosts` entries
  are separate, which is why David was told to run `ssh-keygen -R` for several
  names. DESIGN §6 says peers paired with an old identity must be unpaired and
  paired again.
- **Gap:** The user cleans up several entries and several files by hand.
- **Change:** Add **Reconnect** as a single flow (#89). Replace the old identity
  only after the new power-button confirmation, then update every alias in the
  managed SSH configuration. For entries in files Link doesn't manage, list the
  stale entries and update them after approval. Never silently accept a new
  identity.

### 9. Unpair a computer or revoke a lost laptop

- **Goal:** Remove a lost laptop's access to every other machine.
- **Start:** David is at Tower. The laptop was paired with Tower and Thumper,
  and also had a personal SSH key on the clock Pi. The laptop is offline or in
  someone else's hands.
- **Ideal flow:**
  1. On Tower, open the laptop and choose **Remove access**.
  2. The dialog lists where that laptop is known to have access: Tower, Thumper,
     and any keys distributed from Tower.
  3. Confirm. Tower removes its access immediately and asks Thumper to remove
     it too.
  4. A result shows each machine as removed or pending, and lists any manual
     step, such as removing a key on the Pi.
- **Today:** **Unpair…** says: "This deletes the pairing keys and removes this
  host's access to your account. The host stays in the list." `unpair` in
  `daemon/src/manager.rs` removes only local data: the peer's authorized key,
  secrets, stored host key and input settings. It doesn't notify the peer. The
  remaining entry can be deleted with **Remove Saved Host**, which says "Keys
  on the remote host are not changed." Personal keys are managed separately
  under **My Keys** and **Authorized Keys**.
- **Gap:** Unpairing is local and one-sided. The leftover entry looks like an
  SSH host. There is no view of all the access one computer has.
- **Change:** **Disconnect** tells the other computer to forget the pairing
  when it is reachable, and asks whether to remove the leftover entry. **This
  computer was lost** removes access on this machine and asks other linked
  computers to do the same. List every key by the computer and direction it
  belongs to. Unpairing removes the mutual SSH keys. Warn if removal leaves the
  machine with no working SSH key while password login is disabled.

### 10. Find out why something doesn't work

- **Goal:** Learn why the pointer won't cross to Thumper, and fix it.
- **Start:** David is at Tower. Thumper is shown as paired. He moves the mouse
  to the right edge.
- **Ideal flow:** Thumper's row already says "Can't reach Thumper · last seen
  5 minutes ago" or "Thumper can't accept mouse input". Click **Check
  connection** to see a short list of checks, each with a fix. The CLI prints
  the same checks.
- **Today:** On 2026-12-29 the pointer bounced at the edge dozens of times per
  second because Thumper had no input emulation, and the app showed nothing
  (#105). Since 0.4.2-1, `hook` in `daemon/src/manager_input.rs` pauses that
  edge for a minute and sends a notification: "… Check that Chain Link is up
  to date on Thumper." The top of Hosts shows one status line, which displays
  only the first of the general error and the input error. If the daemon isn't
  reachable, `sync_link` hides the whole Link toolbar without explaining why.
  Host rows show source labels and MAC addresses, not whether the computer is
  online. `ammonite-link ctl status` lists discovery, and `ctl ping HOST`
  checks one host. When pairing is rate-limited or receiving is off, the
  receiver drops the request silently, and the sender sees "The other computer
  is not accepting pairing requests now."
- **Gap:** Status is scattered, and many failures give a generic message or no
  message.
- **Change:** Give every computer a visible state: **Ready**, **Offline** or
  **Needs attention**, with the reason. Check input readiness immediately after
  pairing and before enabling an edge. If the daemon is down, show a banner.
  Add **Check connection** and `ammonite-link ctl doctor HOST`, covering the
  daemon, discovery, reachability, versions, input in each direction, clipboard,
  SSH server and key login. Show cooldown time and offer **Retry**.

### 11. Hear, view or open another computer as a workspace (later)

- **Goal:** Play Thumper's audio on Tower's speakers; view the laptop's screen;
  switch to the laptop as if it were another workspace.
- **Start:** Paired computers. David is at Tower.
- **Ideal flow:**
  - On Thumper's page, choose **Play Thumper's sound here**. Tower's sound menu
    shows the source.
  - Choose **View screen**. The other computer shows that its screen is being
    shared, with a way to stop it.
  - Choose **Show as a workspace**. A workspace labelled **Laptop** appears,
    and one click returns to Tower.
- **Today:** **Audio**, **Screen** and **Remote workspace** are disabled and
  labelled **Coming soon**, both when pairing and in **Sharing…**.
  **Transport** reads "Automatic · Choosing SSH is coming soon". Audio is
  planned in #83, screen in #84, remote workspace in #85, and SSH transport in
  #86. A feature not approved at pairing shows "Not approved when pairing" and
  requires pairing again.
- **Gap:** Unfinished features crowd the main controls.
- **Change:** Hide unfinished features until they ship. Then add each as an
  action with a clear direction. Let users add a feature to an existing pairing
  without unpairing, asking the other computer for approval when needed. Move
  connection details under **Advanced**. Carry Link traffic over SSH as
  originally required (#86), without making the user choose.

### 12. Find a computer through desktop search

- **Goal:** Open Thumper or a terminal on it without opening the app first.
- **Start:** David is at Tower and presses Super.
- **Ideal flow:** Type `thump`, `10.0.0.30` or `thumper.local`. One **Thumper**
  result appears above files, showing "Online". Enter opens that computer's
  page. If doclog later supports more actions, offer **Open terminal**.
- **Today:** `daemon/src/search.rs` exports one record per saved host and per
  SSH-config entry to `.local/share/ammonite-link/search-hosts.json` in the
  user's home. doclog reads that source (#91). Activating a result runs
  `ammonite-link --host ID`, which opens the **Hosts** page, puts the name in
  the window title and selects the row for key distribution (`src/ui.rs`).
  Discovered but unsaved computers aren't exported.
- **Gap:** Duplicate hosts produce duplicate results. The result doesn't open
  the computer's settings, and it silently ticks that computer's checkbox.
- **Change:** Export one record per merged computer, including all its names.
  Open that computer's page directly. Keep Link working without doclog.

### 13. Use a language model server found on the LAN

- **Goal:** Use Thumper's model from a chat app, from ammonite-brain or Home
  Assistant, or from a command-line tool.
- **Start:** David is at Tower. Thumper runs ammonite-llm, a llama.cpp
  OpenAI-compatible server on port 8080. Tower may optionally have a small
  local model, plus Whisper for speech-to-text and Piper for speech.
- **Ideal flow:**
  1. Thumper's page shows **AI model: Qwen3-8B-Q4_K_M · Ready**, and model
     servers also appear in **Add computer**.
  2. Click **Use this model**, then choose where to attach it: desktop chat,
     ammonite-brain / Home Assistant, command-line tools, or settings for other
     apps such as `OPENAI_BASE_URL`.
  3. Optionally install local voice and a small local model on the client. The
     client handles speech-to-text, text-to-speech and simple device commands,
     and sends heavier questions to Thumper.
- **Today:** Link has no LLM discovery. Discovery covers Link and SSH
  (`daemon/src/discovery.rs`, DESIGN §5). Users have to know the address and
  configure each client. Thumper's LLM server currently listens on
  `0.0.0.0:8080` with no API key or TLS
  ([#109](https://github.com/webaugur/ammonite/issues/109)). McFloater's brain
  only speaks the Ollama API, so connecting it to llama.cpp needed a separate
  adapter. ammonite-brain is planned in #112.
- **Gap:** Every client is configured by hand, and any device on the LAN can
  use the current LLM API or observe its unencrypted traffic.
- **Change:**
  - **Discovery:** Advertise the model server with Avahi as `_ammonite-llm._tcp`,
    with TXT records for the Link identity, protocol and model name. Also add
    the capability to `_ammonite-link._tcp` so it appears on the same computer.
    Allow adding a server manually by address for machines without Ammonite.
    Merge an LLM service into the existing entry for that computer.
  - **Trust:** Discovery alone grants nothing. Attach only to a paired,
    authenticated computer, or require an explicit choice for a third-party
    server. Carry requests over the authenticated Link or SSH channel, and have
    ammonite-llm listen on localhost or require per-client credentials (#109).
    Give LLM access its own permission, which unpairing revokes. Tell the user
    when prompts will leave this computer.
  - **One-step attach:** Link provides a stable local address, for example
    `http://127.0.0.1:<port>/v1`, so clients don't need changes when DHCP or the
    active model changes. The same setup action configures desktop chat,
    ammonite-brain and Home Assistant, and writes an optional environment file
    with `OPENAI_BASE_URL` and model settings for shells and apps. Offer the
    Ollama-compatible adapter for clients that need it.
  - **Sleep and reboot:** Thumper suspends after 15 idle minutes. When it stops
    answering, clients show "Thumper is asleep or unreachable". A request can
    wake it with the existing Wake-on-LAN support (`src/wake.rs`); one magic
    packet didn't always wake it, so retry and show "Waking Thumper…". During
    boot, show "Starting" until the model has loaded and answers a health
    check. Don't let background health checks keep the server awake. If a
    request is interrupted, tell the client; don't silently join two partial
    answers.
  - **Power:** Thumper hard-resets above its 225 W limit. ammonite-llm must apply
    the 213 W GPU cap at every boot before serving inference. If the cap couldn't
    be applied, keep the server from starting inference and show the reason on
    clients.
  - **Fallback:** If the remote model is unavailable or too slow to wake, use
    the local small model if one is installed, and mark the answer "Answered by
    this computer's small model". Local voice and simple commands keep working.
    With no local model, show a clear error and **Wake and retry**. Return to
    the remote model for the next request after it is healthy. Don't fall back
    to a cloud service unless the user chose one.

### 14. A household member shares two computers

- **Goal:** Use the desktop's keyboard and mouse on a family laptop and copy
  text between them.
- **Start:** The household member is at the desktop. The laptop is on the same
  home network.
- **Ideal flow:** Open Chain Link, click the laptop's name, choose **Use my
  mouse and keyboard there**, and tap the laptop's power button. Done.
- **Today:** Two of the three tabs are **My Keys** and **Authorized Keys**. The
  **Hosts** tab describes itself as "Computers you share with and SSH servers."
  Its controls include **Discover**, **Scan Network**, **Distribute Key…** and
  **Regenerate and Distribute…**, the last styled as the main suggested action.
- **Gap:** The app still looks and reads like the SSH key manager it grew from.
  The About dialog says "Manage SSH keys and the keys authorized to sign in to
  this computer."
- **Change:** Make sharing computers the default view. Hide key management
  under **Keys**. Use the words "computer", "connect" and "terminal" in the
  main view, and keep technical terms in the details.

### 15. Pair a machine that has only a screen and a power button

- **Profile:** Thumper and future machines have a screen and a power button,
  but no keyboard and no mouse.
- **Goal:** Pair from another computer without attaching any input device.
- **Flow:** Start pairing on the other computer. The screen-only machine shows
  the comparison code and tells the user to press its power button. It works
  on the desktop, over a fullscreen window, on the lock screen, on the GDM
  login screen when nobody is logged in, and on text consoles.
- **Accept:** Press the power button. That press is captured exclusively and
  does not open GNOME's power-off dialog or reach logind.
- **Decline:** Do nothing and let the request time out, or decline or block
  from the initiating computer. Either side can run
  `ammonite-link ctl decline` or `ammonite-link ctl block`.
- **Every prompt channel:** In desktop and headless modes alike, the prompt
  goes to a persistent critical desktop notification, /dev/console and text
  login terminals (including getty), wall, and the journal. The PIN fallback
  never sends its PIN to wall or the journal; the power-button comparison code
  may be shown everywhere.
- **Failure:** If pairing cannot finish, both computers discard the partial
  pairing and the user can try again.

### 16. Open a Terminal tab for a paired computer

- Pair with Thumper from Tower.
- In Terminal (Ptyxis), open the **new tab** dropdown and choose **🔗 Thumper**. The new tab runs waypipe over SSH using Thumper's managed Chain Link SSH entry, so Wayland applications started there appear on the local screen.
- Entries for **1**, **2**, and other profiles created by the user remain unchanged, as does the default profile.
- Unpairing or removing Thumper removes its Chain Link profile.
- To remove all Chain Link profiles from the dropdown, run `ammonite-link ctl ptyxis off`. Run `ammonite-link ctl ptyxis on` to restore them.

### 17. Run a graphical application on a paired computer

- From Tower's Wayland desktop, run `ssh thumper`, or open **🔗 Thumper** in Terminal.
- In the remote shell, run for example `gnome-text-editor`. Its window appears on Tower.
- The forwarded shell has its own D-Bus session, so an application already open on Thumper does not receive the new window.
- `ssh thumper hostname`, `scp`, `rsync` and `git` use ordinary SSH.
- If Thumper does not have waypipe, the session prints one line and opens an ordinary shell.
- Disable forwarding with `ammonite-link ctl waypipe off`; restore it with `ammonite-link ctl waypipe on`.

## SSH folder sharing (0.5.9)

David, 2027-01-02: "add ssh file sharing when we pair. share the Documents folder or a Public folder or both."

- When pairing from the Chain Link app, choose **Folders to share with it**: Public (default), Documents, Public and Documents, or Nothing. The other computer only needs its power button pressed.
- After pairing, each computer shows the folders the other shares in the file manager sidebar (Ammonite Shell, Nautilus and GTK file choosers), for example **🔗 Thumper Public** and **🔗 Thumper Documents**. Opening one connects over SFTP with the Chain Link certificate, without a password.
- Change the choice later on the computer's page in Chain Link, or with `ammonite-link ctl share thumper documents`. The other computer updates its sidebar within about 30 seconds.
- Choosing Nothing removes the entries on the other computer. Unpairing removes them on the computer that unpairs.
- The choice decides what appears in the sidebar. It is not a security boundary, because the paired certificate already allows a full SSH login as the same user.

## Audio sharing over SSH (0.5.10)

- Run `ammonite-link ctl audio thumper on`, or switch on **Audio** on Thumper's page in Chain Link.
- This computer then has **🔗 Thumper Speakers** and **🔗 Thumper Microphone** in its sound settings and in apps. Playing to the speakers plays on Thumper; recording from the microphone records Thumper's microphone.
- Thumper can turn audio on separately to use this computer's speakers and microphone.
- `ammonite-link ctl audio thumper off` removes the devices. They also go away when the machines are unpaired, and come back on their own after Thumper sleeps or the network drops.
- Your default output and input do not change; pick the 🔗 device in the app or in sound settings.

## Prioritized changes

### 1. Information architecture

1. **Open on Linked computers.** Show each connected computer with its status.
   Put **SSH hosts** in a separate section of the same app, for devices that
   only run SSH. Keep one underlying store, since David wanted one host-sharing
   app. A linked computer's terminal settings live on that computer's page.
2. **Put nearby computers in Add computer.** One action covers Link pairing,
   SSH-only devices and manual addresses. Accept a hostname or IP. Move manual
   scanning into that dialog.
3. **Move keys and bulk actions out of the main view.** Keep **My Keys**,
   **Authorized Keys**, bulk **Distribute Key…** and **Regenerate and
   Distribute…** under **Keys**. Don't make key regeneration the highlighted
   action.
4. **Give each computer one page** with its main actions: control it, open a
   terminal, share clipboard, and later sound and screen. Put fingerprints,
   addresses, transport and disconnecting under details.

### 2. Core behavior

5. **One entry per machine**, matched by host key or fingerprint, with automatic
   pruning or a merge offer (**David's decision**). Clean up existing entries
   on upgrade.
6. **Mutual SSH on power-button pairing**, generating missing keys and limiting
   each key with `from=`. Update addresses automatically over the authenticated
   channel and write managed SSH config entries (**David's decision**). Then
   disable SSH password logins only after a verified key login, keeping console
   access and a documented way back (**David's decision**).
7. **Visual screen layout and role switching**, with direction chosen
   independently of who started pairing.
8. **Reconnect and revoke as complete flows**, updating both sides, all aliases
   and all related keys.

### 3. Status feedback

9. **Show readiness on every computer.** Check each feature after pairing and
   when the app opens. Show a banner if the Link service isn't running.
10. **Replace generic errors with a reason and a fix.** Add **Check connection**
    and the same checks to the CLI. Keep every GUI action available from
    `ammonite-link ctl`.
11. **Show what pairing granted** when it finishes, instead of only a toast.

### 4. Naming and defaults

| Current | Suggested |
|---|---|
| Hosts | Linked computers, and SSH hosts |
| Pair… / Pair by Address… / Add Host… | **Add computer**, then **Connect** |
| Sharing (global switch) | **Share this computer** |
| Accept pairing requests | **Allow new computers to ask to connect** |
| Sharing… (per host) | Click the computer to open it |
| Allow SSH shell access | **Terminal access**, showing both directions |
| Transport | **Connection**, under Advanced |
| Unpair… / Remove Saved Host | **Disconnect…** / **Forget computer** |

- Keep Link enabled by default on Live, desktop and headless systems. Keep
  physical power-button acceptance.
- Connect with clipboard and mutual SSH, as David decided. Ask about screen
  position after connecting.
- Hide features that aren't available yet.
- Change the desktop description and keywords to describe sharing between
  computers, and make a fresh install usable without logging out.

### 5. New features

12. **Discover and attach LLM servers** (use case 13). Start with discovery and
    authenticated access, then one-step attachment for chat, ammonite-brain,
    Home Assistant and apps. Add wake, status and local fallback alongside it.
13. **Audio, screen and remote workspace** (#83–#85), using the same computer
    page and the same direction wording.
14. **Sync and ZeroTier** (#89, #90), as additional addresses and backup of the
    same entries.
