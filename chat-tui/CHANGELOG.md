# Changelog

## Unreleased

### Added
- The Windows binary has an icon and version information.

### Changed
- The Windows device id is read through the registry API. Previously, `reg.exe` was started to read
  it. The id is unchanged.
- Status messages are shorter. Warnings and confirmation dialogs are unchanged.

## 0.7.0

### Added
- Messages sent in a call while the peer is absent are stored in the open save and are sent when
  the peer returns, including after a restart.
- The history of a call is kept from one day to the next.
- With `/set reopen on`, open calls are reopened at the next start.

### Changed
- chat-core is released apart from chat now, on the same releases page, each release titled by
  its date. /update with betas on takes the newest of chat's, never chat-core's.
- With more than one save, the one to open is picked from a list, as chat starts and from
  /install, in place of typing its name.
- The console's lines are highlighted: where each comes from, what went right, what's under way
  and what went wrong, commands, addresses, paths and numbers, and the room and people's names.
  Peers' messages aren't.
- /quit (and q, exit, close, bd, bw) is gone: /leave leaves the room on screen, /quitall quits.
- /leave closes a room that's still opening, failed to open or has closed, too.

### Fixed
- /leave writes the room's kept history before it goes, and says so if the save refused it.
- Cookie authentication with a running tor succeeds, in rooms and for `chat --update`. Previously,
  it failed with "tor's challenge is malformed".
- The built-in Tor starts when the temporary folder is world-writable, for example in a container.
- A delayed key exchange packet from the previous session no longer interrupts delivery after a
  rekey. Previously, messages were delayed by up to approximately 70 seconds.
- A new message no longer receives the id of a recent message. Previously, the recipient discarded
  such a message as a repeat, and it was reported as delivered.

## 0.6.1

### Changed

- One look across the screens: secondary text in the terminal's own faint style, in place of the
  dark grey and cyan some used; every box drawn with the same edges, title and corners; and every
  question, field and list in one kind of box, its keys on the bottom edge and a note under it.
- One bottom bar on every screen: where you are, your identity and nick, the last message, and the
  keys of what's open.
- The welcome and an empty room's text sit in the chat's own box, and with the sidebar hidden the
  chat's title shows the room's state and unread messages elsewhere.
- The cursor is a block in NORMAL and a bar in every field.

### Fixed

- A signing key made from a password in the settings goes back to the settings, not into the chat.
- A save's news or a new key that comes up over a page keeps the page under its box.
- Locking keeps what was open; while locked, a paste goes to the passphrase and the mouse does
  nothing.
- A refused room id, save name or empty passphrase keeps its box open, with what was typed.
- chat builds with Rust 1.92 again, the oldest it names.

## 0.6.0

- chat in the terminal, built on chat-core: rooms with no server and no accounts, end-to-end
  encrypted, through Tor by default (built in, nothing to install), or direct for speed.
- Messages, replies, mentions, direct messages and delivery marks; verify codes; signing keys
  (AGE or PGP, made here, from a password, or from a file); calls between verified keys; moving a
  room with the people whose codes you compared.
- Files and pictures, cleaned of where, when and with what they were made; QR codes for invites.
- Saves: settings, keys, kept rooms and histories sealed with a passphrase, with an authenticator
  app, self-destruct and a shadow passphrase; the lock screen and the panic key.
- Tor bridges, router port mapping, new Tor circuits on demand.
- The settings page: a page for each section with the sections on the left, rows under their
  headings, the picked row's help and /set command, search, the signing identity's own page, and
  a last page with every row. chat starts on it, and goes on the network once it's left.
- A file browser for picking a signing key file, a file to send (`/send` alone), the folder to
  save a file in (`/saveto N`, or `s` on the files page) and the folder to export the signing key
  to (`/exportkey`, after asking); and a box to paste a signing key into.
- The chat screen's modes (INSERT, NORMAL and COMMAND), the command line's menu, the console over
  the chat, showing or hiding the sidebar, console and chat, the mouse wheel, and the help page.
- `/install` says what it saves and asks first, offers a save that's there already, and sets up the
  device lock, a security key or the authenticator it was asked for; the device lock says what
  would lose the save before it locks it.
- Notifications for files offered; colours made readable on the terminal's background, and the
  picked row shaded.
- `--simple` (plain lines in and out, also when there's no terminal) and `--json`, and the rest
  of the command line's options.
- The files page as a page: what's offered and yours, what each is doing, the details on the
  left; a picture opens on a page of its own. Links in the chat are underlined, and open on a
  click where the terminal takes OSC 8.
- Using a tor that's already running (`torlaunch`, `torsocks`, `torcontrol`, `torpassword`); the
  Linux sandbox; a device lock that speaks to the TPM itself where systemd's credential service
  isn't there.
- Ctrl+N fills in a random password first; Ctrl+J lists the rooms kept in the save.
- `/update` and `chat --update`: the newest release from GitHub (with `/set betas on`, betas too),
  installed only once its SHA256SUMS checks out against the release key, and downloaded through
  Tor in Tor mode (`chat --update`: when the save it opens, or `--routing`, chose Tor). Peers are
  told which build this is, so they can check it. With the sandbox up, chat-updater, a second process, does the
  installing. The terminal's theme is followed as it changes, and where the limit on locked
  memory is finite, keys and the conversation still stay out of swap.
