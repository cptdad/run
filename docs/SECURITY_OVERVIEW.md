# Rún — Security Overview

This document explains what Rún protects against, how, and where the protection stops. It is
written for readers who want to decide whether to trust the app. It describes the shipped Android
and iOS apps. The relay server is described from the client's side: what the client sends it and
what the operator says it keeps.

Two companion documents go deeper:

- `docs/vault-relay-internals.md` is the detailed engineering reference for the vault, key
  handling, wipe logic and the relay protocol.
- `docs/PRIVACY_POLICY.md` lists what data exists, where it goes and how long the relay keeps it.

If this overview and the code disagree, the code is right and this document is a bug. Please
report it.

---

## 1. Threat model

Rún is built mainly for one situation: **someone takes your phone and tries to read it**, possibly
with a commercial forensic extraction tool, possibly after the phone has been unlocked at least once
since it was powered on.

The adversaries considered, in order of priority:

1. **Physical possession of the phone.** An examiner with the device, a full filesystem image (taken
   before or after first unlock), and time to work offline. Goal: nothing readable at rest, nothing
   readable from an image without your credential, and a self-wipe that destroys the keys when the
   app is abandoned or guessed at.
2. **A curious or compromised relay.** The relay operator, or anyone who takes over the relay host.
   Goal: the relay never sees message content, never learns your IP address, and holds nothing that
   names you. It does see traffic metadata, listed in section 5.
3. **A network observer.** Your ISP, a Wi-Fi operator, or anyone on the path. Goal: they see Tor
   traffic and nothing more about who you talk to.

**Out of scope.** Rún does not defend against:

- **A compromised operating system** (a rooted or jailbroken phone with an attacker's code in it, a
  malicious keyboard, a hostile accessibility service). Such code sees what you see and type.
- **A contact who leaks.** Anyone you message can photograph their screen, forward what you said, or
  hand over their own phone. Screenshots inside Rún are blocked on both platforms (see below), which
  does not stop a second camera pointed at the screen.
- **Targeted malware on an unlocked phone**, or someone who watches you unlock it, or who forces you
  to.
- **Push providers.** If you turn notifications on, Google, Apple or your UnifiedPush server learns
  that something arrived for your device and when. Content never goes through them.

## 2. The vault

Everything the app keeps on the device (contacts, aliases, keys, inbox addresses, ratchet state)
lives in one encrypted database, the vault. **Messages are not written to disk at all.** What the
app keeps in memory, and for how long:

- **A message you have opened** is erased when you leave its chat or the app locks. After that, no
  late network reply can put it back on a closed screen or into a locked session.
- **A message still waiting to be shown** because its sender is not yet confirmed (a group member
  your phone has not matched to a contact yet, or a group whose invitation has not arrived) stays
  in memory until it is shown or the app locks. It is never shown more than ten minutes after it
  arrived and is dropped from memory at the next background check or conversation refresh after
  that (there is no separate timer), or at the lock. If the app locks first it is
  lost unseen: by then the relay has normally deleted its copy. A waiting message from a confirmed
  sender stays until its chat shows it or the app locks.
- **Locking ends everything.** On lock, background or wipe every waiting message is discarded and
  nothing about them is saved, not even a count.
- On Android, opening Group Info leaves the group chat, so the chat's messages are erased; on iOS
  Group Info is a sheet over the chat and they stay until you leave the chat.
- A message from another conversation can appear inside the chat you have open (a private message
  shown in a group, a message of another group shown in a group or in a private chat). By design it
  is shown there in full, on both platforms, and accessibility services can read it like any other
  text on screen. Release builds block screenshots on both platforms, so no notice is sent. Only on
  an iPhone where the block is not in place (a future iOS that treats secure text fields
  differently; debug builds) a screenshot is detected instead: a notice then goes to the chat you
  have open AND to every conversation whose message is in that chat's list (once each, best effort,
  never retried), so the people in those conversations learn of the capture too.

"Erased" means the app drops every reference to the text. What the app cannot control: copies the
operating system keeps in memory it manages itself (text layout and drawing caches, the accessibility
tree, the system's own string copies) and when the runtime's garbage collector reuses that memory.
These have not been measured on a device.

### Encryption and the two factors

The vault is a SQLCipher database (AES-256). Its key is wrapped in two layers:

1. an inner layer under a key derived from your **PIN or passphrase**, and
2. an outer layer under a **device key** held by the platform keystore.

Neither factor opens the vault alone. Your PIN is checked against a stored verifier in constant
time. Nothing about the PIN is stored in plaintext.

**Key derivation.** New vaults and every PIN change use **Argon2id at 64 MiB of memory, 3 passes,
1 lane**. Each vault records the cost it was created with and keeps using it. Vaults created by
older versions (PBKDF2) still open and are upgraded to Argon2id on the next successful unlock.
Release builds run Argon2id from the same reference C sources on both platforms.

Note on debug builds: a debug build (one you compile yourself in debug mode) uses a deliberately
weak cost of 1 MiB × 1 pass so testing stays fast. Do not keep real data in a debug build. If a
vault created by a debug build is later opened by a release build, the release build re-derives it
at the release cost on that first unlock.

### What the device key really is

The device key is hardware-rooted **at rest** on both platforms. It is not exportable and is tied
to this handset, so copying the vault files to another machine gets an attacker nothing. Its limits:

- **Android.** The device key is a Tink AES keyset. On disk it is wrapped by a non-exportable
  Android Keystore key (StrongBox when the phone has one, otherwise the TEE) that only works while
  the device is unlocked. Once the app unwraps the keyset, it is ordinary software key material in
  the app's memory.
- **iOS.** The device key is a Keychain item that can only be read while the device has a passcode
  and is unlocked (`WhenPasscodeSetThisDeviceOnly`). By default it is **not** a Secure Enclave key.

So by default, **on a phone that is powered on and has been unlocked, the device key can be
reached, and your vault rests on your PIN or passphrase and the Argon2id cost.** A 6-digit PIN has
one million possible values. An attacker who has the device key and the wrapped blobs can try them
offline, where no attempt counter runs. The higher protection levels exist because of this.

A phone with **no screen lock** gives the device key away for free. Rún detects this at every
unlock and forces such a phone onto the Maximum level, after you acknowledge what that means.

### The three protection levels

You pick a level at first run. You can change it later in Settings.

| | Decent | Secure | Maximum |
|---|---|---|---|
| Credential | 6-digit PIN | 6-digit PIN | Passphrase, at least ~70 bits estimated |
| Hardware-bound vault key | no | yes, biometric | no |
| Recovery code | no | yes | no |
| Idle auto-lock | 15 min | 2 min | 60 s |
| Wipe if not opened for | 180 days | 90 days | 7 days |
| Wipe after wrong attempts in a row | 10 | 8 | 5 |

On every level, the app also wipes after 30 wrong attempts within 24 hours, whether or not they
were in a row. Leaving the app (backgrounding it) locks the vault and clears its keys from memory
on every level.

**Decent** relies on the PIN and the Argon2id cost. It is not built to survive a determined
examiner who holds the device key.

**Secure** adds a **hardware-bound key**. The vault key's outer layer is wrapped by a key that
lives in the phone's secure hardware and is only released after a **strong biometric** check, with
no passcode fallback:

- Android: an RSA key in the Android Keystore (StrongBox if present, otherwise the TEE), requiring
  a Class 3 biometric for every use.
- iOS: a P-256 key generated inside the Secure Enclave, with access control `biometryCurrentSet`.

Knowing your PIN is then not enough. The vault also needs your fingerprint or face on that phone.
A forced biometric unlock still works, and a passcode cracked by a forensic tool does not.
Changing enrolled fingerprints or faces destroys this key by design. The recovery code below is
then the only way back in. This level needs biometrics enrolled and is unavailable otherwise.

**Maximum** replaces the PIN with a passphrase that must estimate at roughly 70 bits or more. The
estimate is deliberately conservative: words are scored as word choices, not letters, and a run of
letters typed without spaces is scored as natural language, so a song line or a quote does not
qualify however long it is. It uses no biometrics and no hardware binding. Its strength comes from the passphrase alone, so it
stays shut even after the device key has been extracted. It also uses a password-style message
keyboard so the system keyboard does not learn your words.
On iOS, Rún blocks third-party keyboards inside the app at every level, so only the system
keyboard sees what you type there. Android cannot block them, so on message fields Rún instead
asks the keyboard not to learn from what you type (a no-personalized-learning hint).

### The recovery code: a second way into the vault

When you enable Secure, the app shows you a **recovery code** once: 160 random bits written as
32 Base32 characters. The app never stores it. It stores the vault's database key wrapped under a
key derived from the code, and that wrapped blob is itself sealed with the default device key.

This is a **second, independent way to decrypt the vault**. Cryptographically it does not need
your PIN or your biometric: anyone who has the code and this phone's default device key can
recover the database key. The in-app recovery screen also asks for your PIN and counts wrong
entries toward the 30-per-day wipe limit, but that is app logic, not cryptography. **Store the code as
carefully as the phone itself.** After a recovery on a phone that can still hardware-bind, the
binding is switched straight back on under the **same** recovery code, which stays valid — keep
guarding it. Only if the phone can no longer hardware-bind does the binding stay off; the used code
then opens nothing, and turning the binding back on later creates a new code.

### Wipe

A wipe **destroys the keys first** (Keystore and Keychain keys, the wrapped device keyset, the
credential and recovery blobs) and then deletes the files. What remains on disk is ciphertext with
no key. A wipe also clears Debug mode, the external proxy setting and the in-memory contact data,
and it sends a best-effort, non-blocking request asking the relay to forget push registrations.

Wipes happen on the inactivity and wrong-attempt limits above. On Android the inactivity wipe
runs when the limit passes, also while the phone is locked and Rún is not opened: every unlock of
the vault sets one system alarm for the limit, and after a restart the alarm is set again once the
phone has been unlocked. Usually it runs within an hour of the limit (on Android 12 and later the
system documents that bound, Doze aside); after a restart where the limit has already passed, about
ten minutes after that first unlock. It cannot run while the phone is switched off or not yet
unlocked after a restart, and it does not run if the app was force-stopped or the system paused it
as unused; then, as on iPhone, it runs the next time the app is opened after the limit, on an
unlocked phone. On iPhone nothing erases the vault while the app is never opened. You can also trigger one after
moving to a new phone, or when a vault file has no credential left to open it ("Erase and start
over"). A wipe or tamper decision is only made on positive evidence. A missing or unreadable value
that could come from an old install or an interrupted setup is repaired, never treated as grounds
to wipe. A temporarily unavailable keystore makes the app wait and try again.

Other on-device measures: no cloud backup (backup is disabled); on Android, screenshots, screen
recording and the app-switcher preview are blocked; on iOS the app's windows are drawn under a
secure text field's layer, which iOS leaves out of screenshots and recordings (measured on iOS 27
with three capture paths; it rests on how iOS treats such fields, not on a documented promise, and
the app falls back to detecting a screenshot and warning if the field ever looks different), and the
app-switcher preview and screen recording are covered as a second layer.

## 3. Transport

- **Tor only.** The app ships its own Tor client and reaches the relay only as a **Tor onion
  service**. Relay HTTP runs inside the onion connection. The onion service encrypts the connection
  end to end and authenticates the relay's onion address, so there is no TLS layer on top.
- **No clearnet in release builds.** A release build refuses any relay that is not a `.onion`
  address. A direct, non-Tor connection exists only in debug builds for emulator testing.
- **Fail-closed.** If Tor is unavailable, messaging is off. The app never falls back to a direct
  connection. Names go to Tor unresolved (SOCKS5h), so no local DNS lookup reveals the relay.
- **Tor configuration.** The app keeps its Tor guard state between launches, which is better for
  anonymity than picking new guards every time. The data is deleted on every wipe. To work around
  slow guards, the app spreads circuits across Tor's three primary guards instead of using one.
  That gives a hostile guard more chances to be in your path, a trade made for reliability. After
  you leave the app, Tor may keep running for a short, capped time (at most about three minutes, and
  never on Maximum) so a quick return reconnects faster. The vault is locked during that time.

### External SOCKS proxy mode (Android)

Instead of the built-in Tor, you can point the Android app at a SOCKS5 proxy you run, on the phone
(for example Orbot) or on your local network. The embedded Tor is then not started, and every relay
request goes to your proxy. If the proxy is unreachable, messaging stops. This mode lets you
**watch every request the app makes** and use a Tor you already trust. The proxy sees request
metadata and the relay capability tokens, never message content. See
`docs/external-socks-proxy.md` for setup, a logging forwarder, and the risks. Among them: the app
keeps dialling the configured address on any network, and on Android another app can listen on a
loopback port while your proxy app is not running.

## 4. Messaging

Since version 3.0, every text and every other message with content between two contacts is
encrypted with **post-quantum encryption (ML-KEM-768 together with X25519)** inside a Double
Ratchet, and there is no other way to send a message to a contact. The exceptions carry no text:
the address announcement and the empty key messages that open a pairing, and the "secure channel
lost" notice. What the encryption covers, and what it does not, is set out below and in section 8,
"Post-quantum encryption: what it does not cover".

### Pairing

Contacts are added **in person by QR code**. Each phone shows a code and scans the other's. Each
code carries:

- 32 random bytes from that phone (its "half"), shown in the clear;
- the relay inbox addresses that phone made for this contact and the capabilities to write to
  them, when the code is shown after the phone has made them; the first code, shown at once, does
  not have them yet, and they follow in the address announcement;
- a one-time X25519 public key made for this pairing only;
- a hash (SHA-256) of that phone's first ML-KEM-768 public key. The key itself is not in the
  code.

Each phone combines its own one-time private key with the other phone's one-time public key, and
everything the conversation starts from (the pairing secret the vault stores and the first ratchet
keys) is derived from that result together with the two halves. The one-time private keys are held
only in the app's memory, are never written to the vault, and are overwritten once the contact is
saved or the pairing is abandoned (this follows from the code; it has not been checked in a memory
image).

The two ML-KEM public keys travel in the first messages after the scan. Each phone accepts the
other's key only if it matches the hash in the code it scanned, so the key is vouched for by the
code you saw in person. No text, invitation or introduction is sent until each phone has mixed into
its keys both an ML-KEM secret it encapsulated to the other phone's checked key and one the other
phone encapsulated to its own (section "The ratchet"). The app sends the few short key messages
this needs by itself; a new pairing is normally ready after the address announcement and two or three key
messages. If the two phones derived different keys, the add-contact screen says "Pairing didn't
work" and nothing more is sent.

A code without the one-time key or without the ML-KEM hash comes from an older version (2.0 or
earlier). 3.0 refuses it: no contact is saved and the screen asks the other person to update.

A contact you already have can also **introduce** two of their contacts remotely. The two
introduced phones then exchange one-time X25519 public keys and ML-KEM-768 public keys through the
introducer, and derive their first keys from them the same way. An introduction completes only when
both sides carry both kinds of key; otherwise it ends with no contact on either phone. The
introducer does not learn the resulting keys (short of breaking the X25519 exchange that passes
through it), but could substitute its own keys and sit in the middle undetected. You trust an introduced contact exactly as far as you trust the person who introduced
them. Introduced contacts are labelled as such and carry the notice "Pair again in person for the
highest security", which goes away only when the two pair in person.

One difference from scanning: each introduced phone keeps its one-time X25519 private key and its
ML-KEM key in the vault from the moment it accepts until the introduction completes on that phone,
because the other side's answer can arrive much later. A copy of that vault taken in this window
lets its holder complete the introduction in that phone's place, and, with recorded relay traffic,
read the address announcement and key messages of the first exchange (no text is sent before the
exchange is complete). This follows from the code; it has not been tested against a copied vault.

### The ratchet

Every message to a contact rides the **RAT2 Double Ratchet**: texts, the address announcement,
the introduction steps, relay-group invitations, joins and key messages, and the screenshot and
protection-level notices. Its parts:

- **Key steps.** Whenever a phone answers on a new chain from the other phone, it makes a fresh
  X25519 key pair and also encapsulates a fresh secret to the other phone's current ML-KEM-768
  public key. Both the X25519 result and the ML-KEM secret go into the root key through one
  HKDF-SHA256 step, which also binds both X25519 public keys and hashes of the ML-KEM public key
  and ciphertext. A phone replaces its own ML-KEM key in the step right after it has used that key
  to decapsulate. So every key step mixes in both a classical and a post-quantum secret, and an
  attacker has to break both.
- **Messages.** Message keys come from the chain key with HMAC-SHA256 and are used once; each
  message is AES-256-GCM with the whole header as associated data. The header (the sender's
  current X25519 public key, its current ML-KEM public key, the ML-KEM ciphertext of the step,
  and two message counters) is not encrypted.
- **A new peer ML-KEM key needs a voucher.** A phone believes the other phone's first ML-KEM key
  only if it matches the pairing code's hash (scan), the key from the accept message
  (introduction), or, for a contact upgraded from 2.0, the first one its messages show (below).
  Every later key is believed only after this phone has encapsulated to the previous one.
- **Content waits for both secrets.** Text and every other message with content are sent and
  accepted only on a chain whose root has mixed an ML-KEM secret from each side. The first chains
  of a pairing are keyed by X25519 and the code alone and carry only the address announcement and
  key messages.
- **What the state holds**, per contact, in the vault: the root key, the current sending and
  receiving chain keys, the phone's current X25519 private key and ML-KEM private key (stored as
  its 64-byte seed), the other phone's current public keys, message counters, up to 128 skipped
  message keys for messages that arrived out of order, and how the contact was born (scan,
  introduction or upgrade), which never changes for that state.

What this gives: past message keys are deleted as the chain moves on (**forward secrecy**), and
a key step the attacker did not see locks them out again (**post-compromise recovery**). Because
the ML-KEM secrets never appear on the wire, someone who records the traffic today and has a
quantum computer later cannot follow the key steps. A conversation in which only one side ever
writes has forward secrecy but no post-compromise recovery: the key steps need answers. Skipped
keys expire after 24 hours; an expired key is deleted from the vault the next time that
conversation is used or the app is unlocked, whichever comes first.

**There is no fall-back.** If the ratchet cannot be used for a message (for example its stored
state cannot be read at that moment), that send fails; nothing is sent another way, and the
ratchet is never restarted from the pairing secret. If the stored state is proven damaged, the app
marks the contact "secure channel lost", tells the other phone so it shows the same, and refuses to
send until you pair again.

### Contacts and groups from 2.0: the first unlock on 3.0

The first time a 3.0 app is unlocked, it does the following once, and repeats any step that was
interrupted at the next unlock:

- **Contacts made without the one-time key exchange are removed** (paired before version 1.6.70,
  or with a phone that ran an older version). Their ratchet started from a
  pairing secret anyone with a picture of both codes could compute, so 3.0 does not keep them. They
  are deleted like a manual delete, together with their inboxes on the relay, and a dialog says how
  many were removed. Messages still waiting from them are lost; pair again in person to talk to
  that person.
- **Old groups are removed**: every group that was not a relay group in the new format (see
  "Groups"), with its messages and keys. The relay deletes of this phone's own inboxes for them are
  queued and sent once a connection is up. A dialog says so; the groups have to be created again.
- **Every other contact is upgraded in place.** Its ratchet state gets an ML-KEM-768 key and is
  marked as born by upgrade, for good; the stored pairing secret is replaced by a one-way
  derivation of it; the per-contact group inbox and the bookkeeping 2.0 kept are deleted. The
  phone then sends one first message on the old chain, carrying its new ML-KEM key. Until the
  other phone runs 3.0 and answers, the contact shows "Waiting for update" and no text is sent.
  After that, every key step mixes an ML-KEM secret. Such a contact carries the notice "Pair again
  in person for the highest security" (why: section 8).

After the first unlock, a message in a 2.0 form (a 2.0 ratchet message, a text in the old static
envelope, a signal of an old group) is acknowledged and dropped without changing anything; an
invitation to an old-format group is declined. A 2.0 phone cannot talk to a 3.0 phone.

Every request a 3.0 app makes carries a protocol header (`X-Proto: 3`). The relay has a switch
its operator can turn on, after which it refuses requests without that header, that is, from 2.0
apps. The switch is on the relay side; this document does not say whether it is on.

**Pairing again** (both people in the same place, "Pair again" on each other's contact, then
scan) gives a contact new keys from a pairing in person. The contact keeps its name and memory
note, the notice goes away, and messages from it that you have not opened yet are lost.

### The static envelope: only the "secure channel lost" notice

One message does not use the ratchet: the notice that tells the other phone its secure channel is
lost, because the state that would seal it is the thing that is gone. It is sealed with AES-256-GCM
under a key derived from the stored pairing secret, which has **no forward secrecy**. It carries no
content. It is sent only to the contact's control inbox, and the receiver opens a static envelope
only there and only as this notice; anything else in that form is dropped. Someone who can compute
the stored pairing secret can forge this notice and so make one contact show "secure channel lost"
(section 8).

**What a seized phone or a recorded relay can recover**, in short:

- **Recorded relay traffic alone** opens nothing.
- **Phone opened later.** Messages the receiving phone has already received and processed cannot be
  decrypted from what remains in either phone's vault. This is pinned by automated tests that run
  every key derivation in the code against everything both simulated phones store; it is not a
  measurement on real devices, and whether old copies survive in flash memory below the file system
  has not been examined. What an opened vault does give: messages still in transit or not yet
  processed by the receiving phone, skipped keys not yet expired, the ability to impersonate you to
  that contact and the contact to you until the next key step the attacker does not see, and the
  ability to forge the "secure channel lost" notice.
- **Traffic before 3.0** stays as open as it was: for a contact upgraded from 2.0, whoever filmed
  both codes at the original pairing and has a quantum computer, or copied a phone before the
  upgrade, can read what was sent after that point and before the first ML-KEM step.

Messages without the replay fields described below are dropped, never accepted as a downgrade.

### Anti-replay and binding

Ratchet messages are protected by the ratchet's own message numbering: each message key is used
once, and a message the ratchet has already passed is dropped. The "secure channel lost" notice
carries, inside the encryption, a per-contact **counter** and an **epoch**; the receiver accepts only
strictly increasing counters, within a bounded jump. It also checks a **channel tag** and the
**destination inbox**, so the relay cannot move a genuine notice to another inbox or reflect your
own back at you.

### Padding and metadata

Before encryption, every ratchet message is padded with random bytes so that the whole upload is
one of five sizes (powers of two from 4 KiB to 64 KiB); key messages are padded to the smallest
size like a short text, so the relay cannot tell them apart by size. The "secure channel lost"
notice is padded to a power-of-two size between 256 bytes and 128 KiB. The relay sees size
classes, not lengths. There are no read receipts, typing indicators or user identifiers. A send
time rounded down to the minute travels inside the encryption.

### Groups

Every group is a **relay group**. Groups made before 3.0 were removed at the first unlock (above);
3.0 reads only the current group format.

A relay group has a group object on the relay: numbered member slots, each tied to one inbox that
member made for that group, and one encrypted member list written by the group's admin. The member
list holds the group name, each member's slot and a public key made for that group only, and a
fresh group secret for each version of the list. Messages are encrypted under keys that move
forward with every message and come from that secret; each message carries one short code per
recipient that proves the sender to that recipient only (no signature, so no one can prove to an
outsider who wrote it). A message is one upload; the relay copies it to every other member.
Invitations travel over the one-to-one ratchet.

**Member key chains.** Each member gets the group secret wrapped under a key made from two parts:
the X25519 key the admin and that member share for this group, and the current value of a one-way
chain that belongs to that member's group key. The starting value of each chain is made by the
member (or the creator) and handed to the admin inside their one-to-one ratchet; no phone keeps it
in that form. When a version of the member list is installed, every phone steps the chain values it
holds past that version, in the same write. After that, neither a member's nor the admin's stored
state can rebuild the key that opened an earlier version, even with the X25519 keys broken.

- **A member the admin holds no usable chain for is left out** of the next member list. That
  member's app says it can no longer read or send in the group, and the admin sees "Invite again".
- **Absent members are removed.** The admin's app removes a member it has not heard from for 30
  days: no group message from that member opened and committed on the admin's phone, and no valid
  answer to a key request. A message counts from at most 48 hours after its version was installed,
  so old posts released late cannot keep a member in. The check runs only while the admin's app is
  unlocked.
- **Handing over the admin role.** The outgoing admin sends the chain values to the new admin over
  their one-to-one ratchet and freezes the membership until the new admin acknowledges them; only
  then is the hand-over member list published. The outgoing admin can cancel the hand-over, and it
  lapses after 7 days without an acknowledgement.
- **Keys are renewed**: the admin's app asks each member that is one of its contacts for a new
  group key about once a week, and the member list is renewed when it changes and at least every 7 days while the admin's phone
  is online. The admin's own group key is renewed too.

What is weaker in a relay group, in short:

- The relay knows the group: that it exists, how many slots it has, which inboxes belong to it,
  when the member list changes, and which slot posts when. It cannot read the name, the members
  or the messages.
- Nobody picks a name in a group. Each phone shows a member under its own name for that contact,
  or, for someone it does not know yet, under the name the admin uses for them. The admin decides
  who is in the group, and joining introduces the new member to the members who are not yet their
  contacts; accepting the invitation is consent to that. To tell which members are already
  contacts, each member's app sends the others short codes made from secrets it shares with its
  contacts; from them the others learn no more than an upper limit, in steps of 16, on how many
  contacts it has.
- There is no Double Ratchet and no ML-KEM step inside a group. Within one version of the member
  list, keys only move forward; someone who opens one member's vault reads that version's messages
  the phone has not received yet, messages of replaced versions whose receiving keys the phone
  still keeps (up to 48 hours, at most 32 versions), and can post as that member until it is
  removed. Earlier versions stay closed (above).
- Authentication inside a group is classical: the per-recipient codes rest on X25519. A member
  with a quantum computer could make a message look as if another member wrote it.
- When a member leaves, the relay stops delivering to them at once, but the others' key changes
  only with the admin's next member list. When a member is removed, the new list changes the key at
  once, but a dishonest relay can delay other members from learning of it.

## 5. The relay

The relay is a store-and-forward server reached only as a Tor onion service. It is operated by the
app provider.

- **Capability model.** There are no accounts. Each conversation uses opaque inbox addresses. To
  read an inbox you need its read capability, and to write to it you need its write capability.
  These are random bearer tokens, and the relay stores only a one-way hash of them. The read
  capability is effectively the inbox owner's key (it can also delete the inbox and rotate
  capabilities), so it is kept only inside your vault. You can rotate it per contact ("Reset relay
  access"). Wrong-capability, missing and locked inboxes all get the same `404`.
- **Proof-of-work.** Creating an inbox requires solving a SHA-256 proof-of-work puzzle set by the
  relay, to make bulk inbox creation expensive.
- **Delivery.** The app fetches messages under a short lease and confirms them afterwards. The
  relay deletes a message when it is confirmed, or when it expires.

**What it keeps** (consistent with the privacy policy):

- Encrypted message blobs, **in memory only**, until confirmed or expired. Ordinary messages expire
  after **24 hours** (the relay's default; the app asks for no longer); pairing and other control
  signals ask for **7 days**, the relay's maximum. Nothing is kept longer than 7 days.
- Inbox records (address, capability hash, expiry, a lockout counter): a new inbox expires after
  **90 days** if never used, and one its owner uses is kept for up to **one year** of inactivity. These records are
  periodically written to disk on an encrypted volume.
- Push tokens or UnifiedPush endpoints, stored with the inbox records, only if you turn
  notifications on.
- For each relay group: the group record (numbered slots, which inbox belongs to each slot,
  capability hashes, expiry) and the encrypted member list, which it cannot read. Replaced member
  lists are kept for up to **7 days**. A group that never got its first member list expires after
  **7 days**; otherwise a group is kept until **one year** after it was last used, or until it is
  dissolved. These records are written to disk on the same encrypted volume, in a file of their
  own.
- Diagnostics you chose to send (section 6).
- An operational log (errors, counts, configuration) that is also forwarded to a log server run by
  the provider. No log line carries an inbox address, a capability, a push token or message data.
  Both the host's own journal and the log server keep lines for 30 days, and only the relay,
  Tor and proxy units are forwarded (`RELAY_SPEC.md` §7). The web server in front of the relay
  keeps no access log.

**What it can see anyway:** when inboxes are written and read, and which inboxes one Tor session
touches. When the app connects, it asks for the pending counts of all your inboxes in one request,
so the relay learns your full set of inbox addresses at once. It also sees size classes and timing.
For a relay group the relay knows the group, its slots and their inboxes, when the member list
changes, and which slot posts when; the app also asks for the pending counts of all your
relay-group inboxes together, in one request, on every unread check. Some request features show the
kind of traffic: whether a message is allowed to wake the recipient, and whether it is text or
control. The ratchet header is not encrypted, so the relay can also tell a ratchet message from the
"secure channel lost" notice, and sees when a key step happens (a new public key appears in the
header). If you enabled notifications, it can link your inboxes to a push token. It cannot see your
IP address or any message content.

**What a hostile relay can do:** drop, delay or withhold messages; show a message a second time
once; keep a contact upgraded from 2.0 in "Waiting for update" by withholding the other phone's
first 3.0 message; make the add-contact screen of a new pairing show "Pairing didn't work" by serving junk before the genuine
first message (the notice clears when that message arrives, and nothing is deleted unless you tap
"Start again"); and choose when the app shows its "new version available" notice. In a relay group
it can also deliver a message to only some members, stop members from posting by pretending the
group is at an older version, put a member's group into "needs a new invite" by serving a member
list that does not verify, and delay the effect of a removal as described in section 4. It cannot
inject readable messages, read your traffic, add a reader to a relay group, or learn
who you are from the relay connection.

**On iOS it can also put any text on your lock screen under Rún's name.** The relay operator holds
the APNs key, and iOS shows a push's alert text itself, without running any Rún code, so a hostile
relay (or anyone with that key) can send notifications with chosen text, for example a fake
message preview. Each one also leaves a record in the iOS notification store, outside the app, until
Rún next clears delivered notifications (it does so when it locks, and when it is opened and left
again without unlocking) or wipes. Android is not affected:
FCM hands the message to the app first, and the app removes any display fields before anything is
shown. If you use notifications on iOS and do not want this risk, turn them off in Rún or in iOS
Settings → Rún → Notifications.

**The relay source code is not published yet.** The client is published first, together with
a written specification of the relay's behaviour (`RELAY_SPEC.md`: endpoints, what each stores,
for how long, what is logged). Publishing the relay's source would not let you check anything
more: you cannot see which code the server actually runs, so it would be one more operator
statement. Its retention and logging therefore remain statements by the operator that you cannot
check, and the design treats the relay as untrusted for that reason: the client is meant to stay
safe even if those statements are false. The relay source is planned for when you can run your
own relay, which is the point at which reading it tells you something.

## 6. Diagnostics

Nothing here is sent unless you act. Everything goes only to the relay, over the same Tor
connection, so the relay can tell which session sent it.

- **Report a bug.** Sends the text you typed, the app version and the platform name. Kept for
  90 days.
- **Debug mode.** Off by default and behind a consent dialog. While it is on, the app streams a
  scrubbed diagnostic log about once a second: fixed phrases and numbers, with no names, message
  content, addresses, keys or inbox identifiers. Kept for 14 days.
- **Connect-time report.** Sent **only while Debug mode is on**, once per connection: platform, app
  version, connection time rounded to 5 seconds, and a coded list of connection phases. Kept for 30
  days. It is not sent in external proxy mode.
- **Connection log panel.** The panel behind a triple tap on the "connecting" caption is local only.
  It is held in memory, uses fixed phrases, and is cleared on lock and wipe.

## 7. Review history

Rún has had **no independent third-party security review**. All review so far has been internal:
repeated rounds through 2026, done with AI assistance and checked by hand. They looked at the
vault, key handling, wipe paths, the message protocol and the relay interaction against the threat
model above. Findings were reproduced before they were fixed, and many fixes come with tests that
pin the behaviour. This is not a substitute for outside review. No cryptographer has reviewed the
protocol. The protocol description is public so that anyone can read and check it. Treat the
design as unreviewed by outsiders.

## 8. Known limitations

These are open gaps and accepted trade-offs. Each line says what it means for you.

### Traces left on the device

- **File timestamps show roughly when you last used the app.** The file that records your last
  unlock is encrypted, but the filesystem's modification time is not, and an image can read it.
- **An examiner can read that timestamp and set the phone's clock to just after it**, so the
  inactivity wipe does not fire. On Android, someone who knows the phone's passcode can also
  force-stop Rún, which cancels its alarm, or restart the phone with the clock set back. The
  inactivity wipe works against neglect, not against a careful examiner.
- **The system's alarm list shows when the Android alarm will go off**, and with it roughly when
  the vault was last unlocked. It can be read over USB debugging or with root access.
- **The names of stored items reveal your settings.** Even without any key, an examiner can tell
  whether the hardware-bound key is in use and whether a recovery code exists. A one-byte marker
  showing which wrapping scheme is used is also unencrypted.
- **For each relay group you are in, the vault holds** its name, every member's group
  public key, your own group key and the current value of your key chain (as admin, every
  member's chain value), your access to the group on the relay and, if you are the admin, the
  admin access. Leaving or
  deleting a relay group removes all of it at once, even without a connection; if the relay could not
  be told yet, only the group's ID and your access to your slot and inbox stay until it has been
  (no name, no member, no key). A relay group you were removed from stays, keys included, until you
  delete it.
- **Notes about groups you left before 3.0** (the group's ID and who its admin was) are deleted at
  the first unlock on 3.0, with the old groups themselves. Relay groups keep no such note.
- **On Android, Tor's data directory stays between launches**, so an image taken after first unlock
  shows the app has used Tor. Every wipe deletes it.
- **On Android with UnifiedPush**, a settings file shows that push was configured and names the push
  server. After you turn push off, deleted entries can linger in freed database pages until the next
  wipe.
- **On iOS, some copies of key material in memory cannot be reliably erased**: copies made when
  data crosses between the Swift and Kotlin layers, copies inside Apple's CryptoKit during X25519
  operations (ratchet steps and the one-time pairing key exchange), register and compiler copies
  inside the ML-KEM library, and two copies of the database key that the database engine keeps
  while the vault is open. On Android, the ML-KEM library (BouncyCastle) keeps internal copies the
  app cannot erase; they are left to the garbage collector. All of these live only in the running
  process (see "Post-quantum encryption: what it does not cover" below).
- **After you leave the app, the process may linger up to about three minutes** (not on Maximum)
  with the vault locked but freed memory from the session not yet cleared.
- **On iOS, uninstalling may leave a few Keychain items** until you reinstall or reset the device.
  They are useless without your credential.
- **The system keeps the camera and notification permissions after a wipe.** Rún asks for the
  camera only to scan pairing codes and for notifications only when you turn push on, so a granted
  permission shows that the feature was used. On Android 13 and later a wipe asks the system to
  revoke both (it takes effect when the app's process ends). On Android 11 and 12 and on iOS there
  is no way for the app to revoke them.
- **On Android, the notification channels stay on record after a wipe.** A wipe deletes the message
  channel and the background-connection channel, but Android keeps deleted channels and the app's
  notification settings show "N categories deleted", which shows the app posted notifications.

### Counters and settings that fail open

- **The wrong-attempt counter can be rolled back.** Someone who can write to the app's storage can
  restore an older valid copy and reset the count. And the counter only limits guesses made in the
  app. Guessing offline against an extracted vault is limited only by the Argon2id cost and the
  strength of your credential.
- **The 30-per-day limit resets if its record is damaged**, which someone with write access to the
  storage can do on purpose.
- **On iOS, deleting both the attempt counter and its marker resets the count to zero** instead of
  triggering a wipe.
- **The Debug mode setting can be replayed.** An old "on" record restored from an earlier image is
  accepted. The worst case is that the scrubbed diagnostic upload you once agreed to turns back on.
- **On Android, a failed disk write can look like it succeeded** in some places, because the check
  reads back an in-memory copy.
- **On Android, the push-replay guard lives in memory only**, so a replayed push wake-up can wake
  the app again after a restart. Wake-ups carry no content.
- **On Android, a notification setting turned on under a much older version may read as off after
  upgrading.** Turn it on again.
- **Switching from a PIN level to Maximum normally re-keys the database once.** If that re-key fails and rolls back, a
  database write at that exact moment could leave pages under two different keys, which the repair
  logic does not fully handle. It needs a rare failure and precise timing, but the result can be
  loss of the vault.

### Post-quantum encryption: what it does not cover

The ratchet mixes ML-KEM-768 into every key step (section 4). These are the limits of that, each
with what an attacker needs and what they get.

- **A contact upgraded from 2.0 rests, for its first ML-KEM key, on the old channel.** Its first
  ML-KEM key is vouched for only by the 2.0 X25519 channel, not by a code you saw. *Needs:* while
  the upgrade is open (from your first unlock on 3.0 until the other phone has updated and
  answered), the ability to follow and forge the old channel: a current copy of either phone's
  ratchet state, or the pictures of both codes from the original pairing, the recorded traffic
  since then and a quantum computer at that time. *Gets:* they can put in a key of their own and
  sit in the middle of that contact from then on, undetected. Traffic that is only recorded now
  and attacked later with a quantum computer stays closed, because the ML-KEM secrets never
  appear on the wire. Separately, traffic sent before the first ML-KEM step stays as open as it
  was under 2.0 (section 4). Only pairing again in person removes this; such contacts carry the
  notice "Pair again in person for the highest security".
- **An introduced contact is only as safe as the introducer.** *Needs:* a dishonest introducer, or
  control of the introducer's phone during the introduction. *Gets:* it can hand both sides its own
  keys and read and change everything between them, undetected, until the two pair in person. Such
  contacts carry the same notice.
- **Someone who filmed both codes at pairing and has a quantum computer** can derive the first
  chains of that pairing, which are keyed by X25519 and the codes alone. *Gets:* the address
  announcement (inbox addresses and write capabilities), which they can read; where the
  addresses were not in the scanned code, they can also forge it and so redirect where that phone
  sends (addresses taken from a code shown in person cannot be replaced); they can break that
  pairing so it has to be done again; and they can compute the stored pairing secret and so forge
  the "secure channel lost" notice for that contact. All of this is a denial of service or a
  redirection: no text is sent on those chains, and they cannot read or forge messages, because
  every later chain needs an ML-KEM secret encapsulated to the key the code vouched for. The same
  holds for a contact upgraded from 2.0 once its upgrade has finished; while the upgrade is open,
  the first point of this list applies.
- **A memory capture of an unlocked session** on a rooted or exploited phone yields the current
  ratchet state of the contacts used in that session and copies of the states it replaced since
  the unlock. On a rooted Android emulator (2026-12-23, at the Maximum and Secure levels) such a
  capture found dozens of copies of the current state and, on Maximum, of the state it replaced,
  while the vault was unlocked; after
  the lock the process had ended within one to two seconds (Maximum), so there was nothing left
  to capture. *Gets:* with traffic recorded during that session, the messages of that session.
  On the other levels the process can stay up for the short, capped time described in section 3.
  The iPhone was not measured; its process is not ended after a lock.
- **Skipped message keys and deferred control messages stay in the vault for up to 24 hours**
  (deferred ones mostly 10 minutes): keys for one-to-one messages that arrived out of order, and
  control messages (group invitations, member lists, introduction steps) sealed under the ratchet
  that the app set aside so that opening them would not destroy the keys of texts still waiting.
  In groups, skipped keys and the receiving keys of replaced versions stay up to 48 hours.
  *Needs:* the phone and your credential within that window. *Gets:* those messages.
- **Library internals cannot be wiped by the app**: BouncyCastle's internal arrays on Android, and
  Swift and compiler copies on iOS (see "Traces left on the device"). They live only in the running
  process.
- **Other parts stay classical**: the per-recipient codes in groups (above), Tor's own handshake,
  the hardware-bound key of the Secure level (RSA-2048 or P-256), and the signatures the relay puts
  on its notices and picture themes.

### Ratchet and pairing

- **An opened vault lets someone impersonate you to your contacts until the next key step they do
  not see**, for every contact. The vault holds the pairing secrets, write capabilities and current
  ratchet state.
- **A conversation in which only one side writes does not heal.** Key steps need answers, so such a
  conversation has forward secrecy but no post-compromise recovery.
- **Introductions keep the one-time keys in the vault for a while.** Until an introduction
  completes on a phone, a copy of that phone's vault can complete it in that phone's place and
  read the first, text-free exchange (section 4). A scanned pairing never stores its one-time keys.
- **A lost secure channel needs a new pairing.** Damaged ratchet state is never repaired by
  restarting from the pairing secret. The contact shows "secure channel lost" and stays unusable
  until you pair again. Someone holding an opened vault image of either phone, or able to compute
  the pairing secret (above), can also forge the notice that causes this, for that one contact.
- **A contact upgraded from 2.0 cannot be used until the other phone runs 3.0.** It shows "Waiting
  for update" for as long as that takes; a person who never updates stays unreachable.
- **Contacts and groups removed at the first unlock on 3.0 cannot be restored.** Their unopened
  messages are gone; contacts have to be paired again in person and groups created again.
- **A pairing whose code was edited may not say why it fails.** If someone substitutes or edits a
  displayed code (already a full man-in-the-middle, as with any pairing), one phone can end up
  waiting for the other instead of reporting a failure.
- **The ratchet roles come from one shared derivation at pairing.** A modified client can act as the
  wrong role; the two phones then derive different keys. For a scanned pairing the add-contact
  screen reports "Pairing didn't work"; an introduction has no such notice.

### The relay and push

- The relay sees the metadata listed in section 5, including your full set of inboxes at connect
  time and the size of your groups. For relay groups it holds the group itself: its slots, their
  inboxes, and when each slot posts.
- Relay groups have no ML-KEM step and no Double Ratchet inside the group, and their sender
  proof is per recipient, not a signature (section 4, "Groups"). Anyone who can create inboxes can fill the
  relay's limits for groups; while they are full, no one can create a relay group or add a member to
one, and members who were away can miss messages sent while the member list changed.
- A hostile relay can deny service in the ways listed in section 5.
- The relay's retention and logging cannot be checked until its source is published.
- Push providers learn when your device receives something. Push does not go through Tor or the
  external proxy.
- On iOS, whoever holds the relay's APNs key can show any notification text attributed to Rún, and
  each such notification stays in the iOS notification store until Rún next runs and clears it
  (on lock, or on leaving the app while locked) or wipes (section 5). Turning notifications off in iOS Settings removes the risk.

### Build guards (only if you build it yourself)

- The build refuses to put a development relay address into a release build, but Gradle's
  abbreviated task names (`aR` for `assembleRelease`) get around that check. Use full task names
  and run `scripts/verify-release-artifact.sh` on any release you build.
- Debug builds use the weak Argon2id cost and, on the iOS simulator, a direct connection that
  follows HTTP redirects. Never use a debug build for real conversations.

## 9. How to verify

- **Build from source.** The client code is published. Building it yourself is the strongest check
  available today.
- **iOS App Store binaries cannot be matched to the source by users.** Apple encrypts and re-signs
  every App Store binary for each device, so nobody outside Apple can show that a downloaded copy
  was built from this code. If you need that certainty, build and install your own copy with Xcode.
  A self-built copy gets no push notifications, because the relay's Apple push key is tied to the
  official bundle ID. Everything else works.
- **Android.** Reproducible builds, so you can compare the Play or direct-download APK with your own
  build, are planned but not available yet.
- **Watch the traffic.** On Android, the external SOCKS proxy mode (section 3) lets you log every
  request the app makes. This checks behaviour, not the binary: it cannot show what is inside the
  encrypted blobs. See `docs/external-socks-proxy.md`.

## 10. Reporting a vulnerability

See `SECURITY.md` for how to report a vulnerability privately.
