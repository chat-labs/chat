# Changelog

## Unreleased

chat-core released on its own, with a version of its own: chat's protocol, encryption and
networking as a Rust library, with the API every interface uses, and `chat-json`, version 1 of
chat's JSON interface.

### Added

- `protocol::text::console_marks`: the parts of a line of chat's own text (a note, or the
  network's log) to highlight, and what each one is (a `Mark`), for an interface to colour.
- `net::update::set_version` and `net::update::version`: the version of the program chat-core
  runs in, which it updates from and tells peers its build is. An interface with its own version
  sets it as it starts; chat-json's is chat-core's.
- chat-json's `suggest`, before `start`: a new room's id and password, made up as `start`
  makes them, for a program to show and let its user change.
- A call stores unacknowledged messages in an outbox of up to 64 messages and sends them when the
  peer is present and trusted (`RoomConfig::call`, `RoomConfig::outbox`, `Event::Outbox`,
  `CommandError::OutboxFull`). A save stores the outbox sealed (`Save::outbox`,
  `Save::set_outbox`). chat-json reports it in `outbox` and accepts it in `start` with `call`.
- The history id of a call is derived from the two keys (`IdentityKeypair::contact_id`) instead of
  the room of the day. The history is the same on each day.
- Settings store the calls to reopen, identified by the verified key of the peer (`[calls]`).

### Changed

- `/update`, with betas on, takes the newest of chat's releases, not chat-core's.
- The Windows device id is read through the registry API. Previously, `reg.exe` was started to read
  it. The id is unchanged.
- Notices of routine events are shorter.

### Fixed

- chat-json's `start` uses the tor in its route's `tor` (`socks`, `control`, `password`,
  `launch` and `path`), which it read past before, so a room always took the defaults.
- Logging in to a running tor with its cookie (SAFECOOKIE) works: tor's challenge is in capital
  hex, which was taken as malformed.
- chat-json's `start` for a new room with an id and no password makes one up in words, as
  without the id, instead of opening it with an empty password.
- The built-in Tor starts when the temporary folder is world-writable, for example in a container.
- A delayed key exchange packet from the previous session no longer interrupts delivery after a
  rekey. Previously, messages were delayed by up to approximately 70 seconds.
- A new message no longer receives the id of a recent message. Previously, the recipient discarded
  such a message as a repeat, and it was reported as delivered.
