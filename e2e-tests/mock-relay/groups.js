// Relay groups for the mock relay (server.js). Implements section 2 of
// docs/relay-groups-wire.md: a group object with member slots bound to ordinary
// inboxes, one opaque roster blob, and fan-out of a posted blob to every other
// active member's inbox.
//
// Faithful to the contract in status codes, bodies, headers, repeat-safety and
// the order of the checks the relay makes (contract section 4).
// Deliberately NOT mirrored (test doubles do not need them): salted capability
// hashes, lockouts, budgets, lifetime expiry of groups, the snapshot file.
const crypto = require('crypto');
const L = require('./lease');

const b64url = (buf) => buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const GID_RE = /^[A-Za-z0-9_-]{32}$/;
const CAP_RE = /^[A-Za-z0-9_-]{43}$/;
const MAX_SLOTS = 64;
const MAX_POST_BYTES = 16384;
const MAX_ROSTER_BYTES = 49152;
const MAX_ROSTER_BODY_BYTES = 98304;
const MAX_JOIN_BODY_BYTES = 1024;
const MAX_INBOX_BLOBS = 200;
const MAX_INBOX_BYTES = 2 * 1024 * 1024;
const RESERVATION_MS = 7 * 24 * 60 * 60 * 1000;
const YEAR_MS = 365 * 24 * 60 * 60 * 1000;
// Superseded rosters (contract 5.1): kept for the longest blob lifetime after
// they were replaced, at most 64 and 1 048 576 bytes per group, oldest dropped first.
const HISTORY_MS = 7 * 24 * 60 * 60 * 1000;
const MAX_HISTORY = 64;
const MAX_HISTORY_BYTES = 1048576;

const isCap = (v) => typeof v === 'string' && CAP_RE.test(v);
const eq = (a, b) => typeof a === 'string' && typeof b === 'string' && a.length === b.length
  && crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));
const isSlot = (n) => Number.isInteger(n) && n >= 0 && n < MAX_SLOTS;
const parseSlot = (s) => (typeof s === 'string' && /^(0|[1-9][0-9]?)$/.test(s) && Number(s) < MAX_SLOTS ? Number(s) : -1);
const MAX_VERSION = 2147483647;
// X-Roster-Version: plain decimal, 0..2^31-1; -1 otherwise.
const parseVersion = (s) => (typeof s === 'string' && /^(0|[1-9][0-9]{0,9})$/.test(s) && Number(s) <= MAX_VERSION ? Number(s) : -1);
// A JSON body's Content-Type is enforced only when one is sent.
const jsonTypeOk = (h) => h['content-type'] === undefined || /^application\/json\s*(;.*)?$/i.test(h['content-type']);
const parseObject = (raw) => {
  try { const v = JSON.parse(raw.toString('utf8')); return v && typeof v === 'object' && !Array.isArray(v) ? v : null; } catch { return null; }
};

/**
 * @param deps.inboxes    the server's inbox map (id -> { readCap, writeCap, blobs, push, ... })
 * @param deps.dropped    inbox ids the mock has "lost"
 * @param deps.pushCounts id -> recorded push intents
 * @param deps.json       (res, code, obj) => void
 * @param deps.reject     (res) => void, the generic 404
 * @param deps.readBody   (req) => Promise<Buffer>
 */
function createGroups(deps) {
  const { inboxes, dropped, pushCounts, json, reject, readBody } = deps;
  const groups = new Map();      // gid -> { adminCap, version, roster: Buffer|null, stale, expiresAt, slots: [] }
  const boundInbox = new Map();  // inboxId -> { gid, slot }

  const newGroupId = () => b64url(crypto.randomBytes(24)).slice(0, 32);
  const liveInbox = (id) => (dropped.has(id) ? undefined : inboxes.get(id));
  const emptySlot = () => ({ state: 'FREE', inboxId: null, memberCap: null, joinToken: null, reservedUntil: 0 });

  function freeSlot(g, n) {
    const s = g.slots[n];
    if (s.inboxId) boundInbox.delete(s.inboxId);
    g.slots[n] = emptySlot();
  }
  function expireReservations(g, now = Date.now()) {
    g.slots.forEach((s, n) => { if (s.state === 'RESERVED' && s.reservedUntil <= now) freeSlot(g, n); });
  }
  // Binding kills the write capability for good (contract 2.1): the fresh value is discarded.
  function bind(gid, n, inboxId) {
    const box = inboxes.get(inboxId);
    if (box) box.writeCap = b64url(crypto.randomBytes(32));
    boundInbox.set(inboxId, { gid, slot: n });
  }
  function trimHistory(g, now = Date.now()) {
    g.history = g.history.filter((e) => e.replacedAt + HISTORY_MS > now);
    while (g.history.length > MAX_HISTORY) g.history.shift();
    while (g.history.reduce((sum, e) => sum + e.blob.length, 0) > MAX_HISTORY_BYTES) g.history.shift();
  }
  const slotsIn = (g, state) => g.slots.map((s, n) => (s.state === state ? n : -1)).filter((n) => n >= 0);

  const adminOk = (g, h) => isCap(h['x-group-capability']) && eq(h['x-group-capability'], g.adminCap);
  // The slot a member capability authenticates, restricted to [states]; -1 otherwise.
  function memberSlot(g, h, states) {
    const n = parseSlot(h['x-group-slot']);
    if (n < 0 || !isCap(h['x-member-capability'])) return -1;
    const s = g.slots[n];
    if (!states.includes(s.state) || !eq(h['x-member-capability'], s.memberCap)) return -1;
    return n;
  }

  /** Called by the server when an inbox is deleted: frees the slot it was bound to. */
  function onInboxDeleted(inboxId) {
    const b = boundInbox.get(inboxId);
    if (!b) return;
    const g = groups.get(b.gid);
    if (!g) { boundInbox.delete(inboxId); return; }
    if (g.slots[b.slot].state === 'ACTIVE') g.stale = true;
    freeSlot(g, b.slot);
    dropEmptyGroups();
  }
  // An inbox the mock has lost frees its slot before the next group call is
  // served, as the relay does for a deleted or expired inbox.
  function settleGoneInboxes() {
    for (const g of groups.values()) {
      g.slots.forEach((s, n) => {
        if (!s.inboxId || liveInbox(s.inboxId)) return;
        if (s.state === 'ACTIVE') g.stale = true;
        freeSlot(g, n);
      });
    }
  }
  // A group with no reserved, joined or active slot is removed (relay rule since
  // 2026-11-28: a create/commit/leave loop must not leave groups behind). Run
  // before every group call and after an inbox delete, like the relay's own checks.
  function dropEmptyGroups() {
    for (const [gid, g] of groups) {
      expireReservations(g);
      if (g.slots.every((s) => s.state === 'FREE')) groups.delete(gid);
    }
  }
  function reset() { groups.clear(); boundInbox.clear(); }
  function describe() {
    return [...groups.entries()].map(([groupId, g]) => ({
      groupId, version: g.version, stale: g.stale,
      active: slotsIn(g, 'ACTIVE'), joined: slotsIn(g, 'JOINED'), reserved: slotsIn(g, 'RESERVED'),
      history: g.history.map((e) => e.version),
      inboxes: g.slots.map((s, n) => (s.inboxId ? { slot: n, inboxId: s.inboxId } : null)).filter(Boolean),
    }));
  }

  /** Routes a /group request. Returns true when the request was answered. */
  async function handle(req, res, path, method, h) {
    settleGoneInboxes();
    dropEmptyGroups();
    // --- 2.2 create ---
    if (path === '/group' && method === 'POST') {
      await readBody(req);
      const inboxId = h['x-inbox-id'];
      const box = typeof inboxId === 'string' ? liveInbox(inboxId) : undefined;
      if (!box || !eq(h['x-read-capability'], box.readCap)) { reject(res); return true; }
      const adminCap = h['x-new-group-capability'], memberCap = h['x-new-member-capability'];
      if (!isCap(adminCap) || !isCap(memberCap)) { reject(res); return true; }
      const prior = boundInbox.get(inboxId);
      if (prior) {
        const pg = groups.get(prior.gid);
        if (pg && prior.slot === 0 && eq(adminCap, pg.adminCap) && eq(memberCap, pg.slots[0].memberCap)) {
          json(res, 201, { groupId: prior.gid, slot: 0, expiresAt: pg.expiresAt });
        } else {
          json(res, 409, { error: 'inbox already bound' });
        }
        return true;
      }
      const gid = newGroupId();
      const g = { adminCap, version: 0, roster: null, history: [], stale: false, expiresAt: Date.now() + YEAR_MS,
        slots: Array.from({ length: MAX_SLOTS }, emptySlot) };
      g.slots[0] = { state: 'ACTIVE', inboxId, memberCap, joinToken: null, reservedUntil: 0 };
      groups.set(gid, g);
      bind(gid, 0, inboxId);
      json(res, 201, { groupId: gid, slot: 0, expiresAt: g.expiresAt });
      return true;
    }

    const m = path.match(/^\/group\/([^/]+)(?:\/(slot|join|roster|member|admin-capability)(?:\/([^/]+))?)?$/);
    if (!m) return false;
    const gid = m[1], sub = m[2] || '', arg = m[3];
    if (!GID_RE.test(gid)) { await readBody(req); reject(res); return true; }
    // An unknown group is the generic rejection, but only where the relay
    // would look the group up: the shape checks of a request answer first.
    const g = groups.get(gid);
    if (g) { expireReservations(g); trimHistory(g); }

    // --- 2.3 reserve a slot ---
    if (sub === 'slot' && arg === undefined && method === 'POST') {
      await readBody(req);
      const jt = h['x-new-join-token'];
      if (!g || !adminOk(g, h) || !isCap(jt)) { reject(res); return true; }
      const again = g.slots.findIndex((s) => (s.state === 'RESERVED' || s.state === 'JOINED') && eq(jt, s.joinToken));
      if (again >= 0) { json(res, 201, { slot: again, expiresAt: g.slots[again].reservedUntil }); return true; }
      const n = g.slots.findIndex((s) => s.state === 'FREE');
      if (n < 0) { json(res, 409, { error: 'group full' }); return true; }
      g.slots[n] = { state: 'RESERVED', inboxId: null, memberCap: null, joinToken: jt, reservedUntil: Date.now() + RESERVATION_MS };
      json(res, 201, { slot: n, expiresAt: g.slots[n].reservedUntil });
      return true;
    }

    // --- 2.4 withdraw an invite ---
    if (sub === 'slot' && arg !== undefined && method === 'DELETE') {
      const n = parseSlot(arg);
      if (!g || !adminOk(g, h) || n < 0) { reject(res); return true; }
      if (g.slots[n].state === 'ACTIVE') { json(res, 409, { error: 'slot active' }); return true; }
      freeSlot(g, n);
      res.writeHead(204); res.end();
      return true;
    }

    // --- 2.5 join ---
    if (sub === 'join' && arg === undefined && method === 'POST') {
      const raw = await readBody(req);
      if (raw.length > MAX_JOIN_BODY_BYTES) { json(res, 413, { error: 'payload too large' }); return true; }
      const b = jsonTypeOk(h) ? parseObject(raw) : null;
      // Unreadable or wrongly typed: 400. Well-typed with malformed values: the generic rejection.
      if (!b || b.v !== 1 || !Number.isInteger(b.slot)
        || !['jt', 'inboxId', 'rc', 'mc'].every((k) => typeof b[k] === 'string')) {
        json(res, 400, { error: 'request rejected' }); return true;
      }
      if (!g || !isSlot(b.slot) || !isCap(b.jt) || !isCap(b.mc) || !isCap(b.rc)) { reject(res); return true; }
      const s = g.slots[b.slot];
      const box = liveInbox(b.inboxId);
      if (!box || !eq(b.rc, box.readCap) || !s.joinToken || !eq(b.jt, s.joinToken)) { reject(res); return true; }
      if (s.state === 'JOINED' || s.state === 'ACTIVE') {
        if (s.inboxId === b.inboxId && eq(b.mc, s.memberCap)) json(res, 200, { joined: true }); else reject(res);
        return true;
      }
      if (s.state !== 'RESERVED') { reject(res); return true; }
      if (boundInbox.has(b.inboxId)) { json(res, 409, { error: 'inbox already bound' }); return true; }
      g.slots[b.slot] = { state: 'JOINED', inboxId: b.inboxId, memberCap: b.mc, joinToken: s.joinToken, reservedUntil: s.reservedUntil };
      bind(gid, b.slot, b.inboxId);
      json(res, 200, { joined: true });
      return true;
    }

    // --- 2.6 commit a roster / 2.7 read it ---
    if (sub === 'roster' && arg === undefined && method === 'PUT') {
      const raw = await readBody(req);
      if (!isCap(h['x-group-capability'])) { reject(res); return true; }
      if (raw.length > MAX_ROSTER_BODY_BYTES) { json(res, 413, { error: 'payload too large' }); return true; }
      const b = jsonTypeOk(h) ? parseObject(raw) : null;
      const slots = b && Array.isArray(b.slots) ? b.slots : null;
      const blob = b && typeof b.roster === 'string' ? Buffer.from(b.roster, 'base64') : null;
      // The roster must be standard base64 in its one canonical, padded spelling.
      if (!b || b.v !== 1 || !Number.isInteger(b.version) || b.version < 1 || b.version > MAX_VERSION
        || !slots || slots.length < 1
        || slots.length > MAX_SLOTS || !slots.every(isSlot) || new Set(slots).size !== slots.length
        || !blob || blob.length < 1 || blob.length > MAX_ROSTER_BYTES || blob.toString('base64') !== b.roster) {
        json(res, 400, { error: 'request rejected' }); return true;
      }
      if (!g || !adminOk(g, h)) { reject(res); return true; }
      if (b.version === g.version && g.roster && g.roster.equals(blob)) { json(res, 200, { version: g.version }); return true; }
      // Greater than stored, not stored + 1: an admin whose phones hold a newer
      // version than a rolled-back relay must still be able to commit.
      if (b.version <= g.version) { json(res, 409, { error: 'version conflict', version: g.version }); return true; }
      const bad = slots.find((n) => g.slots[n].state !== 'JOINED' && g.slots[n].state !== 'ACTIVE');
      if (bad !== undefined) { json(res, 409, { error: 'slot not joined', slot: bad }); return true; }
      const listed = new Set(slots);
      g.slots.forEach((s, n) => {
        if (listed.has(n)) s.state = 'ACTIVE';
        else if (s.state === 'ACTIVE') freeSlot(g, n);
      });
      if (g.roster) { g.history.push({ version: g.version, blob: g.roster, replacedAt: Date.now() }); trimHistory(g); }
      g.version = b.version; g.roster = blob; g.stale = false; g.expiresAt = Date.now() + YEAR_MS;
      json(res, 200, { version: g.version });
      return true;
    }
    if ((sub === 'roster' || sub === '') && arg === undefined && method === 'GET') {
      // ?version=<n> on the roster read: a shape check, answered before the group is looked up.
      // It comes after the shape checks of the capability headers, which answer the generic 404.
      const sentAdmin = h['x-group-capability'] !== undefined;
      if (sentAdmin ? !isCap(h['x-group-capability']) : (parseSlot(h['x-group-slot']) < 0 || !isCap(h['x-member-capability']))) { reject(res); return true; }
      const params = sub === 'roster' ? new URL(req.url, 'http://x').searchParams.getAll('version') : [];
      const wanted = params.length ? params[0] : null;
      if (params.length > 1 || (wanted !== null && !(parseVersion(wanted) >= 1))) { json(res, 400, { error: 'request rejected' }); return true; }
      // With X-Group-Capability present only the admin capability is tried.
      const asAdmin = h['x-group-capability'] !== undefined;
      const admin = !!g && asAdmin && adminOk(g, h);
      if (!g || (asAdmin ? !admin : memberSlot(g, h, ['JOINED', 'ACTIVE']) < 0)) { reject(res); return true; }
      if (sub === 'roster') {
        const oldest = g.history.length ? g.history[0].version : g.version;
        let version = g.version, blob = g.roster;
        if (wanted !== null) {
          // The lowest version held that is at least the one asked for; empty above the current one.
          const n = Number(wanted);
          const kept = g.history.find((e) => e.version >= n);
          if (kept) { version = kept.version; blob = kept.blob; }
          else if (n > g.version || !g.roster) { version = n; blob = null; }
        }
        json(res, 200, { version, roster: blob ? blob.toString('base64') : '', current: g.version, oldest });
      } else {
        json(res, 200, { version: g.version, active: slotsIn(g, 'ACTIVE'), joined: slotsIn(g, 'JOINED'),
          reserved: admin ? slotsIn(g, 'RESERVED') : [], stale: g.stale, expiresAt: g.expiresAt });
      }
      return true;
    }

    // --- 2.8 post a message ---
    if (sub === '' && method === 'POST') {
      // Order as on the relay: header shape, length, size, version header, empty body, then authentication.
      if (parseSlot(h['x-group-slot']) < 0 || !isCap(h['x-member-capability'])) { await readBody(req); reject(res); return true; }
      if (h['content-length'] === undefined) { await readBody(req); json(res, 411, { error: 'length required' }); return true; }
      const body = await readBody(req);
      if (body.length > MAX_POST_BYTES) { json(res, 413, { error: 'payload too large' }); return true; }
      const version = parseVersion(h['x-roster-version']);
      if (version < 0) { json(res, 400, { error: 'request rejected' }); return true; }
      if (body.length === 0) { json(res, 400, { error: 'empty body' }); return true; }
      const from = g ? memberSlot(g, h, ['ACTIVE']) : -1;
      if (from < 0) { reject(res); return true; }
      if (version !== g.version) {
        json(res, 409, { error: 'roster version', version: g.version }); return true;
      }
      let delivered = 0, skipped = 0;
      g.slots.forEach((s, n) => {
        if (n === from || s.state !== 'ACTIVE') return;
        const box = liveInbox(s.inboxId);
        if (!box) { skipped++; return; }          // lost in this very instant; settled before the next call
        const bytes = box.blobs.reduce((sum, x) => sum + x.data.length, 0);
        if (box.blobs.length >= MAX_INBOX_BLOBS || bytes + body.length > MAX_INBOX_BYTES) { skipped++; return; }
        box.blobs.push(L.makeBlob(body, h['x-no-push'] === '1'));
        delivered++;
        if (box.push && h['x-no-push'] !== '1') pushCounts.set(s.inboxId, (pushCounts.get(s.inboxId) || 0) + 1);
      });
      g.expiresAt = Date.now() + YEAR_MS;
      json(res, 202, { stored: true, delivered, skipped, version: g.version });
      return true;
    }

    // --- 2.9 leave ---
    if (sub === 'member' && arg !== undefined && method === 'DELETE') {
      const n = parseSlot(arg);
      // The slot is the path's; X-Group-Slot is optional but must agree when sent.
      const sent = h['x-group-slot'];
      const s = g && n >= 0 ? g.slots[n] : null;
      if (!s || (sent !== undefined && parseSlot(sent) !== n) || !isCap(h['x-member-capability'])
        || !['JOINED', 'ACTIVE'].includes(s.state) || !eq(h['x-member-capability'], s.memberCap)) { reject(res); return true; }
      if (g.slots[n].state === 'ACTIVE') g.stale = true;
      freeSlot(g, n);
      res.writeHead(204); res.end();
      return true;
    }

    // --- 2.10 rotate the admin capability ---
    if (sub === 'admin-capability' && arg === undefined && method === 'PUT') {
      await readBody(req);
      const next = h['x-new-group-capability'];
      if (!g || !adminOk(g, h) || !isCap(next)) { reject(res); return true; }
      g.adminCap = next;
      json(res, 200, { rotated: true });
      return true;
    }

    // --- 2.11 dissolve ---
    if (sub === '' && method === 'DELETE') {
      if (!g || !adminOk(g, h)) { reject(res); return true; }
      g.slots.forEach((s, n) => freeSlot(g, n));
      groups.delete(gid);
      res.writeHead(204); res.end();
      return true;
    }

    await readBody(req);
    reject(res);
    return true;
  }

  return { handle, onInboxDeleted, reset, describe };
}

module.exports = { createGroups };
