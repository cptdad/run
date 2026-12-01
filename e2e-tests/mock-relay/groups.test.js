#!/usr/bin/env node
// Contract test for the mock relay's group endpoints (docs/relay-groups-wire.md section 2).
// Run: npm run test:mock-groups
const http = require('http');
const crypto = require('crypto');
const { createMockRelay } = require('./server');
const PORT = 8097;

function req(method, path, { headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const h = { ...headers };
    if (body !== undefined && h['content-length'] === undefined && !h['x-omit-length']) h['content-length'] = Buffer.byteLength(body);
    delete h['x-omit-length'];
    const r = http.request({ host: '127.0.0.1', port: PORT, path, method, headers: h }, (res) => {
      const cs = []; res.on('data', (c) => cs.push(c));
      res.on('end', () => { const t = Buffer.concat(cs).toString(); let j; try { j = JSON.parse(t); } catch { j = null; } resolve({ code: res.statusCode, json: j }); });
    });
    r.on('error', reject); if (body !== undefined) r.write(body); r.end();
  });
}
let failures = 0;
const ok = (c, m) => { if (c) console.log('  ok  ', m); else { failures++; console.error('  FAIL', m); } };
const cap = () => crypto.randomBytes(32).toString('base64url');
const isGeneric = (r) => r.code === 404 && r.json && r.json.error === 'request rejected';

async function mint() {
  const ch = (await req('POST', '/inbox')).json;
  return (await req('POST', '/inbox', { headers: { 'x-pow-token': ch.token, 'x-pow-counter': '0' } })).json;
}
const peek = async (box) => (await req('GET', `/inbox/${box.inboxId}/peek`, { headers: { 'x-read-capability': box.readCapability } })).json.pending;
const lease = (box) => req('GET', `/inbox/${box.inboxId}?lease=1`, { headers: { 'x-read-capability': box.readCapability } });

const create = (box, adminCap, memberCap) => req('POST', '/group', { headers: {
  'x-inbox-id': box.inboxId, 'x-read-capability': box.readCapability,
  'x-new-group-capability': adminCap, 'x-new-member-capability': memberCap } });
const reserve = (gid, adminCap, jt) => req('POST', `/group/${gid}/slot`, { headers: { 'x-group-capability': adminCap, 'x-new-join-token': jt } });
const join = (gid, slot, jt, box, mc) => req('POST', `/group/${gid}/join`, {
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify({ v: 1, slot, jt, inboxId: box.inboxId, rc: box.readCapability, mc }) });
const putRoster = (gid, adminCap, version, slots, blob) => req('PUT', `/group/${gid}/roster`, {
  headers: { 'x-group-capability': adminCap, 'content-type': 'application/json' },
  body: JSON.stringify({ v: 1, version, slots, roster: Buffer.from(blob).toString('base64') }) });
const member = (slot, mc) => ({ 'x-group-slot': String(slot), 'x-member-capability': mc });
const post = (gid, slot, mc, version, body, extra = {}) => req('POST', `/group/${gid}`, {
  headers: { ...member(slot, mc), 'x-roster-version': String(version), ...extra }, body });
const state = (gid, headers) => req('GET', `/group/${gid}`, { headers });
const getRoster = (gid, headers) => req('GET', `/group/${gid}/roster`, { headers });

(async () => {
  const server = createMockRelay();
  await new Promise((r) => server.listen(PORT, r));
  try {
    // --- create (2.2) ---
    const aBox = await mint(), adminCap = cap(), aMc = cap();
    const c1 = await create(aBox, adminCap, aMc);
    ok(c1.code === 201 && /^[A-Za-z0-9_-]{32}$/.test(c1.json.groupId) && c1.json.slot === 0, 'create answers 201 with a group id and slot 0');
    const gid = c1.json.groupId;
    const c2 = await create(aBox, adminCap, aMc);
    ok(c2.code === 201 && c2.json.groupId === gid, 'create repeated with the same capabilities returns the same group');
    ok((await create(aBox, cap(), aMc)).code === 409, 'create on a bound inbox with other capabilities answers 409');
    ok(isGeneric(await create({ inboxId: aBox.inboxId, readCapability: cap() }, cap(), cap())), 'create with a wrong read capability gets the generic rejection');
    ok(isGeneric(await req('POST', `/inbox/${aBox.inboxId}`, { headers: { 'x-write-capability': aBox.writeCapability }, body: 'x' })), 'a bound inbox refuses ordinary appends');

    // --- reserve (2.3), join (2.5) ---
    const jtB = cap(), jtC = cap();
    const r1 = await reserve(gid, adminCap, jtB);
    ok(r1.code === 201 && r1.json.slot === 1, 'reserve hands out the lowest free slot');
    ok((await reserve(gid, adminCap, jtB)).json.slot === 1, 'reserve repeated with the same token returns the same slot');
    ok(isGeneric(await reserve(gid, cap(), cap())), 'reserve with a wrong admin capability gets the generic rejection');
    const r2 = await reserve(gid, adminCap, jtC);
    ok(r2.json.slot === 2, 'second reservation gets slot 2');

    const bBox = await mint(), bMc = cap(), cBox = await mint(), cMc = cap();
    ok(isGeneric(await join(gid, 1, cap(), bBox, bMc)), 'join with a wrong token gets the generic rejection');
    ok(isGeneric(await join(gid, 5, jtB, bBox, bMc)), 'join on a slot that is not reserved gets the generic rejection');
    ok((await join(gid, 1, jtB, bBox, bMc)).code === 200, 'join binds the inbox');
    ok((await join(gid, 1, jtB, bBox, bMc)).code === 200, 'join repeated identically answers 200 again');
    ok(isGeneric(await join(gid, 1, jtB, bBox, cap())), 'join repeated with another member capability is rejected');
    ok((await join(gid, 2, jtC, bBox, cMc)).code === 409, 'an inbox bound to one slot cannot join another');
    ok((await join(gid, 2, jtC, cBox, cMc)).code === 200, 'third member joins');

    // --- state and roster reads (2.7) ---
    const s0 = await state(gid, { 'x-group-capability': adminCap });
    ok(s0.code === 200 && s0.json.version === 0 && String(s0.json.active) === '0' && String(s0.json.joined) === '1,2', 'state shows slot 0 active and slots 1,2 joined');
    ok((await state(gid, member(1, bMc))).code === 200, 'a joined member may read the state');
    ok(isGeneric(await state(gid, member(1, cMc))), 'a member capability on the wrong slot is rejected');
    const g0 = await getRoster(gid, member(1, bMc));
    ok(g0.code === 200 && g0.json.version === 0 && g0.json.roster === '', 'roster read before any commit is empty at version 0');

    // --- posting before activation ---
    ok(isGeneric(await post(gid, 1, bMc, 0, 'early')), 'a joined but inactive slot cannot post');

    // --- roster commit (2.6) ---
    const bad = await putRoster(gid, adminCap, 1, [0, 1, 9], 'r');
    ok(bad.code === 409 && bad.json.error === 'slot not joined' && bad.json.slot === 9, 'a roster naming an unjoined slot answers 409 with the slot');
    ok((await putRoster(gid, adminCap, 1, [0, 1, 2], 'roster-one')).code === 200, 'roster version 1 commits');
    ok((await putRoster(gid, adminCap, 1, [0, 1, 2], 'roster-one')).code === 200, 'the same roster repeated answers 200 again');
    ok((await putRoster(gid, adminCap, 1, [0, 1, 2], 'different')).code === 409, 'another blob at the same version answers 409');
    ok(isGeneric(await putRoster(gid, cap(), 2, [0, 1, 2], 'x')), 'roster commit with a wrong admin capability is rejected');
    const g1 = await getRoster(gid, member(2, cMc));
    ok(g1.json.version === 1 && Buffer.from(g1.json.roster, 'base64').toString() === 'roster-one', 'members read the committed roster');

    // --- post and fan-out (2.8) ---
    const stale = await post(gid, 1, bMc, 0, 'old');
    ok(stale.code === 409 && stale.json.error === 'roster version' && stale.json.version === 1, 'a post under an old roster version answers 409 and names the current one');
    ok(await peek(aBox) === 0 && await peek(cBox) === 0, 'a refused post delivers nothing');
    const p1 = await post(gid, 1, bMc, 1, 'hello');
    ok(p1.code === 202 && p1.json.delivered === 2 && p1.json.skipped === 0 && p1.json.version === 1, 'a post reaches the two other members');
    ok(await peek(aBox) === 1 && await peek(cBox) === 1 && await peek(bBox) === 0, 'the sender gets no copy');
    const got = await lease(cBox);
    ok(got.json.blobs.length === 1 && Buffer.from(got.json.blobs[0], 'base64').toString() === 'hello', 'the copy is an ordinary leasable blob');
    ok((await req('POST', `/group/${gid}`, { headers: { ...member(1, bMc), 'x-roster-version': '1', 'content-length': '0' } })).code === 400, 'an empty post answers 400');
    ok((await post(gid, 1, bMc, 1, Buffer.alloc(16385, 1))).code === 413, 'a post over 16 384 bytes answers 413');

    // --- push intent ---
    await req('PUT', `/inbox/${aBox.inboxId}/push`, { headers: { 'x-read-capability': aBox.readCapability }, body: JSON.stringify({ platform: 'fcm', token: 't', env: 'production' }) });
    await post(gid, 1, bMc, 1, 'wake');
    await post(gid, 1, bMc, 1, 'quiet', { 'x-no-push': '1' });
    const pushes = (await req('GET', '/__control/pushes')).json.pushes.find((p) => p.inboxId === aBox.inboxId);
    ok(pushes && pushes.count === 1, 'a post wakes a registered recipient once, and X-No-Push suppresses it');

    // --- removal by roster ---
    ok((await putRoster(gid, adminCap, 2, [0, 1], 'roster-two')).code === 200, 'roster version 2 without slot 2 commits');
    ok(isGeneric(await post(gid, 2, cMc, 2, 'ghost')), 'the removed member can no longer post');
    ok(isGeneric(await getRoster(gid, member(2, cMc))), 'the removed member can no longer read the roster');
    const before = await peek(cBox);
    await post(gid, 1, bMc, 2, 'after removal');
    ok(await peek(cBox) === before, 'the removed member receives nothing new');
    ok(isGeneric(await req('POST', `/inbox/${cBox.inboxId}`, { headers: { 'x-write-capability': cBox.writeCapability }, body: 'x' })), 'an unbound delivery inbox still refuses appends');

    // --- leave (2.9) sets stale; inbox deletion frees a slot ---
    const jtD = cap(), dBox = await mint(), dMc = cap();
    const rd = await reserve(gid, adminCap, jtD);
    ok(rd.json.slot === 2, 'a freed slot number is handed out again');
    await join(gid, 2, jtD, dBox, dMc);
    await putRoster(gid, adminCap, 3, [0, 1, 2], 'roster-three');
    ok(isGeneric(await req('DELETE', `/group/${gid}/member/2`, { headers: member(1, bMc) })), 'a member cannot remove another slot');
    ok((await req('DELETE', `/group/${gid}/member/2`, { headers: member(2, dMc) })).code === 204, 'a member leaves');
    const s3 = await state(gid, { 'x-group-capability': adminCap });
    ok(s3.json.stale === true && String(s3.json.active) === '0,1', 'leaving frees the slot and marks the group stale');
    await req('DELETE', `/inbox/${bBox.inboxId}`, { headers: { 'x-read-capability': bBox.readCapability } });
    const s4 = await state(gid, { 'x-group-capability': adminCap });
    ok(String(s4.json.active) === '0', 'deleting a bound inbox frees its slot');
    ok((await putRoster(gid, adminCap, 4, [0], 'roster-four')).code === 200 && (await state(gid, { 'x-group-capability': adminCap })).json.stale === false, 'the next roster clears the stale flag');

    // --- withdraw (2.4), rotation (2.10), dissolve (2.11) ---
    const jtE = cap();
    const re = await reserve(gid, adminCap, jtE);
    ok((await req('DELETE', `/group/${gid}/slot/${re.json.slot}`, { headers: { 'x-group-capability': adminCap } })).code === 204, 'a reservation can be withdrawn');
    ok((await req('DELETE', `/group/${gid}/slot/0`, { headers: { 'x-group-capability': adminCap } })).code === 409, 'an active slot cannot be withdrawn');
    const newAdmin = cap();
    ok((await req('PUT', `/group/${gid}/admin-capability`, { headers: { 'x-group-capability': adminCap, 'x-new-group-capability': newAdmin } })).code === 200, 'the admin capability rotates');
    ok(isGeneric(await state(gid, { 'x-group-capability': adminCap })), 'the old admin capability stops working');
    ok((await req('DELETE', `/group/${gid}`, { headers: { 'x-group-capability': newAdmin } })).code === 204, 'the group dissolves');
    ok(isGeneric(await state(gid, { 'x-group-capability': newAdmin })), 'a dissolved group is gone');
    ok((await create(aBox, cap(), cap())).code === 201, 'the creator inbox is unbound again after dissolve');

    // --- full group ---
    const fBox = await mint(), fAdmin = cap();
    const fg = (await create(fBox, fAdmin, cap())).json.groupId;
    let last = null;
    for (let i = 0; i < 64; i++) last = await reserve(fg, fAdmin, cap());
    ok(last.code === 409 && last.json.error === 'group full', 'the 65th member slot answers 409 group full');

    ok(isGeneric(await state('A'.repeat(32), { 'x-group-capability': cap() })), 'an unknown group gets the generic rejection');

    // --- revision 3: version rule and the relay's check order (contract section 4) ---
    const hBox = await mint(), hAdmin = cap(), hMc = cap();
    const hg = (await create(hBox, hAdmin, hMc)).json.groupId;
    const iBox = await mint(), iJt = cap(), iMc = cap();
    const iSlot = (await reserve(hg, hAdmin, iJt)).json.slot;
    const rawJoin = (body, headers = { 'content-type': 'application/json' }) => req('POST', '/group/' + hg + '/join', { headers, body });
    const joinBody = (over = {}) => JSON.stringify({ v: 1, slot: iSlot, jt: iJt, inboxId: iBox.inboxId, rc: iBox.readCapability, mc: iMc, ...over });
    const is400 = (r) => r.code === 400 && r.json && r.json.error === 'request rejected';
    ok(is400(await rawJoin('{')), 'a join with unreadable JSON answers 400');
    ok(is400(await rawJoin(joinBody({ slot: '1' }))), 'a join with a wrongly typed field answers 400');
    ok(is400(await rawJoin(joinBody({ v: 2 }))), 'a join with another v answers 400');
    ok(is400(await rawJoin(joinBody(), { 'content-type': 'text/plain' })), 'a join with a wrong Content-Type answers 400');
    ok((await rawJoin(joinBody({ pad: 'x'.repeat(1100) }))).code === 413, 'a join body over 1 024 bytes answers 413');
    ok(isGeneric(await rawJoin(joinBody({ slot: 64 }))), 'a join naming slot 64 gets the generic rejection');
    ok(isGeneric(await rawJoin(joinBody({ mc: 'short' }))), 'a join with a malformed capability gets the generic rejection');
    ok(is400(await req('POST', '/group/' + 'B'.repeat(32) + '/join', { headers: { 'content-type': 'application/json' }, body: '{' })), 'the join shape check answers before the group is looked up');
    ok((await rawJoin(joinBody())).code === 200, 'the well-formed join still succeeds');

    const rawRoster = (body, adminHeader = hAdmin) => req('PUT', '/group/' + hg + '/roster', { headers: { 'x-group-capability': adminHeader, 'content-type': 'application/json' }, body });
    const rosterBody = (version, roster) => JSON.stringify({ v: 1, version, slots: [0, iSlot], roster });
    ok(is400(await rawRoster(rosterBody(1, 'YWI'))), 'a roster in unpadded base64 answers 400');
    ok(is400(await rawRoster(rosterBody(1, 'YWI'), cap())), 'the roster shape check answers before the admin capability is tried');
    ok(is400(await rawRoster(rosterBody(2147483648, 'YWI='))), 'a roster version over 2^31 - 1 answers 400');
    ok((await rawRoster(JSON.stringify({ v: 1, version: 1, slots: [0], roster: 'YWI=', pad: 'x'.repeat(98304) }))).code === 413, 'a roster body over 98 304 bytes answers 413');
    ok((await putRoster(hg, hAdmin, 5, [0, iSlot], 'five')).code === 200, 'a first roster may carry any version above the stored one');
    const lower = await putRoster(hg, hAdmin, 4, [0, iSlot], 'four');
    ok(lower.code === 409 && lower.json.error === 'version conflict' && lower.json.version === 5, 'a lower version answers 409 and names the stored one');
    const ahead = await post(hg, iSlot, iMc, 9, 'held newer');
    ok(ahead.code === 409 && ahead.json.version === 5, 'a post under a newer version than the relay holds answers 409 with the relay version');
    ok((await putRoster(hg, hAdmin, 10, [0, iSlot], 'ten')).code === 200, 'a roster that skips versions commits (heals a rolled-back relay)');
    ok((await state(hg, { 'x-group-capability': hAdmin })).json.version === 10, 'the skipped-to version is the stored one');

    // --- revision 4: superseded rosters are served by version (contract 5.1) ---
    const newest = await getRoster(hg, { 'x-group-capability': hAdmin });
    ok(newest.json.version === 10 && newest.json.current === 10 && newest.json.oldest === 5, 'the newest roster answer carries current and oldest');
    const byVersion = (v, headers = member(iSlot, iMc)) => req('GET', '/group/' + hg + '/roster?version=' + v, { headers });
    const old5 = await byVersion(5);
    ok(old5.code === 200 && old5.json.version === 5 && Buffer.from(old5.json.roster, 'base64').toString() === 'five' && old5.json.current === 10, 'a member reads a superseded roster by version');
    ok(Buffer.from((await byVersion(10)).json.roster, 'base64').toString() === 'ten', 'the current version is served by version too');
    const next7 = await byVersion(7);
    ok(next7.code === 200 && next7.json.version === 10 && Buffer.from(next7.json.roster, 'base64').toString() === 'ten' && next7.json.oldest === 5, 'a version that was skipped is answered with the next one held');
    ok((await byVersion(1)).json.version === 5, 'a version below the oldest is answered with the oldest held');
    const above = await byVersion(11);
    ok(above.json.roster === '' && above.json.version === 11 && above.json.current === 10, 'a version above the current one answers an empty roster');
    ok(is400(await req('GET', '/group/' + hg + '/roster?version=5&version=5', { headers: member(iSlot, iMc) })), 'the version parameter given twice answers 400');
    ok(isGeneric(await req('GET', '/group/' + hg + '/roster?version=abc', { headers: { 'x-member-capability': 'short', 'x-group-slot': '1' } })), 'a malformed capability header is the generic rejection before the version check');
    ok(is400(await byVersion(0)) && is400(await byVersion('x')) && is400(await byVersion('2147483648')), 'a malformed version parameter answers 400');
    ok(is400(await req('GET', '/group/' + 'C'.repeat(32) + '/roster?version=abc', { headers: member(0, cap()) })), 'the version parameter check answers before the group is looked up');
    ok(isGeneric(await byVersion(5, member(iSlot, cap()))), 'a superseded roster needs a valid capability');
    await putRoster(hg, hAdmin, 10, [0, iSlot], 'ten');
    ok((await getRoster(hg, { 'x-group-capability': hAdmin })).json.oldest === 5 && (await req('GET', '/__control/groups')).json.groups.find((x) => x.groupId === hg).history.length === 1, 'a repeated commit adds no history entry');
    for (let v = 11; v <= 76; v++) await putRoster(hg, hAdmin, v, [0, iSlot], 'r' + v);
    const capped = await getRoster(hg, { 'x-group-capability': hAdmin });
    ok(capped.json.current === 76 && capped.json.oldest === 12, 'at most 64 superseded rosters are kept, the oldest dropped first');
    ok((await byVersion(11)).json.version === 12 && Buffer.from((await byVersion(12)).json.roster, 'base64').toString() === 'r12', 'a dropped version is answered with the oldest kept one');
    const big = 'B'.repeat(49152);
    for (let v = 77; v <= 99; v++) await putRoster(hg, hAdmin, v, [0, iSlot], big.slice(0, 49152 - v));
    const afterBig = (await req('GET', '/__control/groups')).json.groups.find((x) => x.groupId === hg).history;
    ok(afterBig.length === 21 && afterBig[0] === 78, 'superseded rosters over 1 048 576 bytes together push the oldest out');
    await putRoster(hg, hAdmin, 100, [0, iSlot], 'ten');

    const postHeaders = (extra) => req('POST', '/group/' + hg, { headers: { ...member(iSlot, iMc), ...extra }, body: 'x' });
    ok(is400(await postHeaders({})), 'a post without X-Roster-Version answers 400');
    ok(is400(await postHeaders({ 'x-roster-version': '0x0a' })), 'a post with a non-decimal X-Roster-Version answers 400');
    ok(is400(await req('POST', '/group/' + hg, { headers: { ...member(iSlot, cap()) }, body: 'x' })), 'the version header check answers before authentication');

    ok(isGeneric(await state(hg, { 'x-group-capability': cap(), ...member(iSlot, iMc) })), 'with an admin header present a valid member capability is not tried');
    ok(isGeneric(await req('DELETE', '/group/' + hg + '/member/' + iSlot, { headers: { 'x-member-capability': iMc, 'x-group-slot': '0' } })), 'a leave whose X-Group-Slot disagrees with the path is rejected');

    // A lost inbox frees its slot and marks the group stale before the next call is served.
    await req('POST', '/__control/drop', { body: JSON.stringify({ inboxId: iBox.inboxId }) });
    const afterLoss = await state(hg, { 'x-group-capability': hAdmin });
    ok(String(afterLoss.json.active) === '0' && afterLoss.json.stale === true, 'a lost delivery inbox frees its slot and marks the group stale');
    await req('POST', '/__control/restore', { body: JSON.stringify({ inboxId: iBox.inboxId }) });
    ok(isGeneric(await post(hg, iSlot, iMc, 100, 'gone')), 'the member of a freed slot can no longer post');

    const jBox = await mint(), jJt = cap(), jMc = cap();
    const jSlot = (await reserve(hg, hAdmin, jJt)).json.slot;
    await join(hg, jSlot, jJt, jBox, jMc);
    ok((await req('DELETE', '/group/' + hg + '/member/' + jSlot, { headers: { 'x-member-capability': jMc } })).code === 204, 'a leave without X-Group-Slot succeeds');
  } catch (e) {
    failures++; console.error('  FAIL (exception)', e);
  } finally {
    server.close();
  }
  console.log(failures ? `\n${failures} FAILED` : '\nall group contract checks passed');
  process.exit(failures ? 1 : 0);
})();
