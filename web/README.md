# The browser controller

Design 63 §3. A page that controls a device through the server and the relay. The protocol, the
encryption, the state and the key positions are Rust, compiled to WebAssembly; the page around
them is plain JavaScript. No npm, no bundler.

| Path | What |
|---|---|
| `crates/qrd-proto` | messages, generated from the client's `message.proto` |
| `crates/qrd-e2e` | encryption v2, checks of the device's key, the page's key and signature |
| `crates/qrd-keymap` | browser key names to key positions on Windows, macOS, Linux |
| `crates/qrd-web-core` | the session: no I/O, the time is passed in |
| `crates/qrd-web` | the thin layer between that and JavaScript |
| `page/` | HTML, CSS, JavaScript; `words.js` has every word in Chinese and English |
| `vectors/` | fixed test data for the encryption, made by `native` with the product's code |
| `native/` | test programs only: `interop`, and `testhost`, a simulated device |
| `test/` | the tests that need Node or Chrome |

## Building

`./build.sh` makes the page and puts it into `../server/src/web/page`. **Those files are
committed**, because the server is compiled on another machine from an export of `server/` alone.
After any change under `web/`, to `message.proto` or to `client/src/server/qrd_valve.rs` (shared with the
client), run it and commit both.

Three checks keep the two together:

* `server/build.rs` compares every file with `manifest.json`; a difference stops the server's build.
* `./build.sh --quick` compares the manifest with a hash of the sources.
* `./build.sh --check` builds again and compares byte by byte. The result does not depend on the
  directory or the user, only on the compiler named in the manifest; with a new compiler, build
  and commit again.

Needed: the `wasm32-unknown-unknown` target and `wasm-bindgen` 0.2.130.

## Testing

* `./test.sh` — native tests, the vectors in both forms, interoperability. Also run by
  `client/release/run-tests.sh`.
* `./test.sh --browser` — the page in Chrome with a throw-away profile, the real server and relay
  on loopback, simulated devices. Needs ffmpeg and openssl. It does not touch the clipboard or the
  browser of whoever runs it.
  Three files: `page.mjs` (signing in, the session, lost connections), `phone.mjs` (fingers, soft
  keyboard, sizes, panel, locking, keyboard without a mouse) and `files.mjs` (doc 71 §6).
* `node test/page.mjs out/samples --minutes 60` — then one session for an hour, watching memory;
  `--show` to see the window, `--shots <directory>` for pictures of the page.
* `node test/probe.mjs` — `test/probe.html` for a phone on the same network: what its browser
  really does with touch, soft keyboards, large canvases, decoders and saving files (doc 71 §1).

## Reconnecting

A lost connection is tried again by itself, six times with growing pauses (`retry_after`). When the
browser is online again, the page is shown again or the computer wakes up, `revive` tries once at
once, also after those six. Each try is an ordinary connection, so the server's limits hold: a
sign-in that has run out ends at the login form. The request of a try nobody asked for carries
`auto: true`, so that the server can leave the idle time as it is. Refusals and "stop sharing" are never retried.

## Silence, waiting and stuck decoders

Doc 70 §6. The session decides (`tell_status`, `Video::unstick`), the page only shows it.

| Nothing received for | What happens |
|---|---|
| 7 s | a notice with "Reconnect now"; input still goes out |
| 15 s | held keys come up, input is paused until something is received, the picture is dimmed |
| 30 s | the connection ends and is tried again |

Only whole messages count as received, so a large picture on a slow network looks like silence. A
hidden page is not judged, and after a gap of more than 2 s between two ticks (sleep) all of this
starts anew. "Waiting for the picture" comes 2 s after connecting, switching the display or coming
back; a screen that does not change is no reason for any of it.

A decoder is replaced when for 2.5 s its queue does not move, or ten frames gave no picture; then
after 5 s, and after 10 s the codec is given up. Ten seconds of pictures in a row clear that count,
one picture does not: some decoders manage only key frames. With fewer frames than that and no picture 8 s
after connecting, it is replaced once.

In `test/rig.mjs`, `link` stands between the browser and the server: `paused` and `rate`.

## Phones

Doc 71 §2 to §5. `touch.js` only collects fingers and keys; what they mean is in `gesture.rs`,
`viewport.rs` and `soft.rs`. Everything that real phones may prove wrong is a constant at the top
of these files or one rule: `route` (what a key of a soft keyboard becomes), `FILLER` (what the hidden
field holds so that deleting can be noticed), `CANVAS_MAX` in `remote.js`.

Every control is in `index.html` once. `Panel::arrange` moves those with a `data-slot` between the bar
and the panel, by the size of the window.

`page/*.png` are made from `icon.svg` by `node test/icons.mjs`.

## Files

Doc 71 §6. A second connection, made when something is to be moved and with a token that the device
gave to the session with the screen. It is the same `Session` with `Config::files` set, which then
never reaches `Active`: nothing that belongs to a screen can get out of it or in. `files.rs` decides
when a block may go and whether what comes fits, `pace.rs` how much may be on its way, `files.js` keeps
the queue and the contents.

* Shown only if the server offers it (`me.files`), the device said at the login that it can
  (`qrd_web_files` in `platform_additions`) and this session may operate the device.
* Fetching is shown only if that announcement also has `"fetch": true`. b81 does not send it, so there
  is only sending to the computer; the code and tests for the other way are in place.
* It ends with the session with the screen and never begins again by itself.
* How far a file has got is counted with `TestDelay` echoes behind the blocks. The device's credit
  is no use for that: near the end of a file it does not change any more.
* The device ends a connection with too many requests, so there are at most 4 a second, credits included.
* What is fetched is only ever bytes to save; nothing is opened or shown here.

## Rules

* Only what the design lists goes out of the page; a new message has to be on the device's list of
  allowed ones as well.
* Text from the server or the device is set as text. The page's policy forbids anything else.
* Nothing secret is stored: the page's key and the session keys stay inside WebAssembly and end
  with the connection. `localStorage` has settings of this browser only (`prefs`), nothing about
  the account, the devices or files.
* Example names only (`control.example.test`), never a real host.
