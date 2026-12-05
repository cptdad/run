#!/usr/bin/env node
// publish-notice — sign a notice for the apps' info window (GET /notice on the relay).
//
// The apps show a notice only if its signature verifies against the public key built into
// them (shared/src/commonMain/kotlin/com/vg/run/RelayNotice.kt): release builds trust the
// PRODUCTION key, debug builds the DEV key. The relay only hands the file out. So this tool,
// and the private key it reads, are the whole authority over what the window can say.
//
//   node scripts/notice/publish-notice.mjs --keygen [--key <file>]
//       Makes the production key pair (default ~/.run-signing/notice-ed25519.pem, mode 600),
//       prints the public key for RelayNotice.PROD_KEY. Refuses to overwrite a key.
//
//   node scripts/notice/publish-notice.mjs --id <n> --dir <folder> [--days 30] [--dev] [--out notice.json]
//                                             [--from x.y.z] [--upto x.y.z] [--platform android|ios]
//                                             [--level decent,secure,maximum] [--debug on|off]
//       <folder> holds one text file per language: en.txt (required), sv.txt, de.txt, …
//       and, to set the window's title, one title file per language: en.title.txt, sv.title.txt, …
//       (one line, at most 60 characters; with any title file, every language that has a text
//       needs one). Without title files the window keeps the app's own title.
//       --id     a whole number HIGHER than every notice published before (an app shows a
//                notice only if its id is higher than the last one it showed).
//       --days   how long the notice lives (1–365, default 30); after that every app ignores it.
//       --from   the lowest app version that shows the notice (that version included).
//       --upto   the highest app version that shows it (that version included).
//       --platform  android or ios: only that platform's apps show it.
//       --level  the protection levels that show it: one to three of decent, secure, maximum,
//                with commas between.
//       --debug  on: only phones where Debug mode (sending debug logs) is switched on.
//                off: only phones where it is off.
//                Who a notice is for is part of what is signed, and each app decides for itself:
//                the relay still hands the same file to everyone and learns nothing about a phone.
//                Rún 2.0.5–2.0.7 were made before a notice could be aimed. They show a notice
//                to everyone or not at all, so a choice that would split them is refused here,
//                and a platform, a level or --debug can only be chosen from 2.0.8 on. They also show
//                their own title whatever is signed.
//       --dev    sign with the dev key (debug builds, dev relay). The dev key is derived from a
//                public string: it protects nothing and is trusted by no release build.
//       Writes the file the relay serves and prints how to put it on a relay host.
//
// Withdraw a notice: delete notice.json on the host (the command is printed too).
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify } from 'node:crypto'
import { existsSync, readFileSync, readdirSync, writeFileSync, mkdirSync, chmodSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'

const LANGS = ['en', 'sv', 'de', 'fr', 'es', 'nb', 'da', 'fi', 'ar', 'fa', 'so', 'ru', 'mk']
const MAX_TEXT_CHARS = 1200           // RelayNotice.MAX_TEXT_CHARS
const MAX_TITLE_CHARS = 60            // RelayNotice.MAX_TITLE_CHARS
const LEVELS = ['decent', 'secure', 'maximum']   // RelayNotice.LEVEL_NAMES
const MAX_DOC_BYTES = 20 * 1024       // RelayNotice.MAX_DOC_BYTES
// RelayNotice.plain refuses these (and every control character but a line break).
const REFUSED = [[0x200b, 0x200b], [0x200e, 0x200f], [0x202a, 0x202e], [0x2066, 0x2069], [0xfeff, 0xfeff]]
// The two public keys the apps are built with (RelayNotice.PROD_KEY / DEV_KEY).
const PROD_PUBLIC = 'wOXTpt53ZkIziUC2_HpPpa50vCY-6yN2yeA43yG1V8A'
const DEV_PUBLIC = 'P6KongV4LmDFs_P7RDpaQI4EroiCjNtH56ojTS0j0OU'
const DEV_SEED_LABEL = 'run-dev-notice-key-v1'
// The apps that read a notice but cannot tell who it is for (RelayNotice before aiming): they
// show every notice that has an `until` date and refuse one whose date is called `ends`.
const UNAIMED_FIRST = [2, 0, 5]
const UNAIMED_LAST = [2, 0, 7]
const PKCS8_ED25519_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex')

const args = process.argv.slice(2)
const flag = (name) => args.includes(`--${name}`)
const die = (msg) => { console.error(`publish-notice: ${msg}`); process.exit(2) }
// An option that is written must have its value: `--from` at the end of the line, or followed
// by another option, would otherwise read as "not given" and widen who the notice is for.
const opt = (name, fallback) => {
    const i = args.indexOf(`--${name}`)
    if (i < 0) return fallback
    const value = args[i + 1]
    if (value === undefined || value.startsWith('--')) die(`--${name} needs a value`)
    return value
}
const b64u = (buf) => Buffer.from(buf).toString('base64url')
const rawPublic = (key) => createPublicKey(key).export({ type: 'spki', format: 'der' }).subarray(-32)
const devKey = () => createPrivateKey({
    key: Buffer.concat([PKCS8_ED25519_PREFIX, createHash('sha256').update(DEV_SEED_LABEL).digest()]), format: 'der', type: 'pkcs8',
})

const keyFile = resolve(opt('key', join(process.env.RUN_SIGNING_DIR ?? join(homedir(), '.run-signing'), 'notice-ed25519.pem')))

if (flag('print-dev-key')) { console.log(b64u(rawPublic(devKey()))); process.exit(0) }

if (flag('keygen')) {
    if (existsSync(keyFile)) die(`${keyFile} exists; a new key would orphan every app that trusts the old one`)
    const { privateKey } = generateKeyPairSync('ed25519')
    mkdirSync(dirname(keyFile), { recursive: true })
    // 'wx': created only if absent, so two runs at once cannot both write a key.
    try { writeFileSync(keyFile, privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600, flag: 'wx' }) }
    catch (e) { die(`${keyFile} could not be created (${e.code ?? e.message}); no key was written`) }
    chmodSync(keyFile, 0o600)
    console.log(`private key: ${keyFile} (keep a copy somewhere safe; it never goes on a relay host)`)
    console.log(`public key for RelayNotice.PROD_KEY: ${b64u(rawPublic(privateKey))}`)
    process.exit(0)
}

const id = Number(opt('id'))
if (!Number.isSafeInteger(id) || id < 1 || id > 999_999_999) die('--id must be a whole number from 1 to 999999999')
const days = Number(opt('days', '30'))
if (!Number.isInteger(days) || days < 1 || days > 365) die('--days must be 1 to 365')
const dir = opt('dir') ?? die('--dir <folder with en.txt, sv.txt, …> is required')
const dev = flag('dev')
const out = resolve(opt('out', 'notice.json'))

// parseAppVersion's grammar (UpdateCheck.kt): three numbers of 1–4 digits, nothing else.
const version = (name) => {
    const raw = opt(name)
    if (raw === undefined) return null
    if (!/^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}$/.test(raw)) die(`--${name} must be a version like 2.0.8`)
    return raw.split('.').map(Number)
}
const cmp = (a, b) => a[0] - b[0] || a[1] - b[1] || a[2] - b[2]
const from = version('from')
const upto = version('upto')
const platform = opt('platform')
if (platform !== undefined && platform !== 'android' && platform !== 'ios') die('--platform must be android or ios')
if (from && upto && cmp(from, upto) > 0) die('--from is higher than --upto: no app would show the notice')
// Where the three apps that cannot be aimed at stand in the chosen range: all in, all out, or split.
const takesFirst = (!from || cmp(from, UNAIMED_FIRST) <= 0) && (!upto || cmp(upto, UNAIMED_FIRST) >= 0)
const takesLast = (!from || cmp(from, UNAIMED_LAST) <= 0) && (!upto || cmp(upto, UNAIMED_LAST) >= 0)
const takesNone = (from && cmp(from, UNAIMED_LAST) > 0) || (upto && cmp(upto, UNAIMED_FIRST) < 0)
if (!takesNone && !(takesFirst && takesLast)) {
    die('Rún 2.0.5, 2.0.6 and 2.0.7 cannot tell who a notice is for: all three show it or none does. Choose a range that takes all three or none of them.')
}
const level = opt('level')
const levels = level === undefined ? null : level.split(',')
if (levels && (levels.some((l) => !LEVELS.includes(l)) || new Set(levels).size !== levels.length)) {
    die(`--level takes one to three of ${LEVELS.join(', ')}, with commas between and none twice`)
}
const debug = opt('debug')
if (debug !== undefined && debug !== 'on' && debug !== 'off') die('--debug must be on or off')
if (!takesNone && (platform || levels || debug)) {
    die('Rún 2.0.5–2.0.7 would show this notice on every platform, at every protection level, with Debug mode on or off. Add --from 2.0.8 (or later) to choose a platform, a level or --debug.')
}
// `ends` instead of `until`: the same date under a name the three older apps do not read, so they refuse the notice.
const ends = String(Math.floor(Date.now() / 1000) + days * 86_400)
const doc = takesNone ? { notice: String(id), ends } : { notice: String(id), until: ends }
if (from) doc.from = from.join('.')
if (upto) doc.upto = upto.join('.')
if (platform) doc.platform = platform
if (levels) doc.level = levels.join(',')
if (debug) doc.debug = debug
const titles = {}
for (const f of readdirSync(dir).filter((f) => f.endsWith('.txt')).sort()) {
    const isTitle = f.endsWith('.title.txt')
    const lang = f.slice(0, isTitle ? -10 : -4)
    if (!LANGS.includes(lang)) die(`${f}: not one of the app's languages (${LANGS.join(' ')})`)
    const text = readFileSync(join(dir, f), 'utf8').replace(/\r\n/g, '\n').trim()
    if (!text) die(`${f} is empty`)
    const max = isTitle ? MAX_TITLE_CHARS : MAX_TEXT_CHARS
    if ([...text].length > max) die(`${f}: ${[...text].length} characters, the window takes ${max}`)
    if (isTitle && text.includes('\n')) die(`${f}: a title is one line`)
    // The app's own rule (RelayNotice.plain): a text it would refuse is refused here, with the
    // place, instead of being signed and then dropped by every phone that picks that language.
    for (const ch of text) {
        const c = ch.codePointAt(0)
        if (c === 0x0a) continue
        if (c < 0x20 || (c >= 0x7f && c <= 0x9f) || REFUSED.some(([a, b]) => c >= a && c <= b)) {
            die(`${f}: character U+${c.toString(16).toUpperCase().padStart(4, '0')} is not shown by the app (control, direction-changing or invisible)`)
        }
    }
    if (isTitle) titles[lang] = text
    else doc[lang] = text
}
if (!doc.en) die('en.txt is required: it is what every language without its own text shows')
// A title is shown in the language of the text shown, so the two sets of languages must match.
const titled = Object.keys(titles)
if (titled.length) {
    const texts = Object.keys(doc).filter((k) => LANGS.includes(k))
    const without = texts.filter((l) => !titled.includes(l))
    const alone = titled.filter((l) => !texts.includes(l))
    if (without.length) die(`no title file for: ${without.join(' ')} (with any title, every language that has a text needs <language>.title.txt)`)
    if (alone.length) die(`a title without a text: ${alone.join(' ')}`)
    for (const l of titled) doc[`title-${l}`] = titles[l]
}

const key = dev ? devKey() : (existsSync(keyFile) ? createPrivateKey(readFileSync(keyFile)) : die(`no key at ${keyFile} (run --keygen once, or pass --dev)`))
const docBytes = Buffer.from(JSON.stringify(doc), 'utf8')
if (docBytes.length > MAX_DOC_BYTES) die(`the document is ${docBytes.length} bytes, the apps take ${MAX_DOC_BYTES}`)
// The apps trust exactly one key each: a file signed with any other is shown by nobody.
const trusted = dev ? DEV_PUBLIC : PROD_PUBLIC
if (b64u(rawPublic(key)) !== trusted) die(`this key is not the one the ${dev ? 'debug' : 'store'} apps trust (${trusted}); nothing was written`)
const sig = sign(null, docBytes, key)
if (!verify(null, docBytes, createPublicKey(key), sig)) die('the signature does not verify (should not happen)')
const file = JSON.stringify({ v: 1, doc: b64u(docBytes), sig: b64u(sig) })
writeFileSync(out, file)

const langs = Object.keys(doc).filter((k) => LANGS.includes(k))
console.log(`notice ${id} (${dev ? 'DEV key: debug builds only' : 'PRODUCTION key'}), ${langs.length} language(s): ${langs.join(' ')}`)
const range = from && upto ? `Rún ${doc.from} to ${doc.upto}` : from ? `Rún ${doc.from} and later` : upto ? `Rún up to ${doc.upto}` : 'every version'
console.log(`shown by: ${range}, ${platform ? `${platform} only` : 'both platforms'}, ${levels ? `protection level ${levels.join(' or ')}` : 'every protection level'}${debug ? `, Debug mode ${debug} only` : ''}${takesNone ? ' (not by Rún 2.0.5–2.0.7)' : ''}`)
console.log(titled.length ? `title: "${titles.en}" (and ${titled.length - 1} other language(s))${takesNone ? '' : '; Rún 2.0.5–2.0.7 show their own title'}` : "title: the app's own")
console.log(`lives until ${new Date(Number(ends) * 1000).toISOString().slice(0, 16)}Z; signed with the key whose public half is ${b64u(rawPublic(key))}`)
console.log(`written: ${out} (${file.length} bytes)\n`)
const ct = dev ? 111 : 103
console.log(`Publish, as root on the Proxmox node (${dev ? 'dev relay, CT 111' : 'PRODUCTION relay, CT 103'}); live within a minute:`)
// The file travels as base64 (letters, digits, + / =): nothing in it means anything to the two
// shells it passes through. The JSON itself has double quotes, which the node's shell would eat.
const b64 = Buffer.from(file, 'utf8').toString('base64')
console.log(`  pct exec ${ct} -- sh -c 'printf %s ${b64} | base64 -d > /var/lib/client-versions/notice.json && chmod 644 /var/lib/client-versions/notice.json'`)
console.log('Withdraw:')
console.log(`  pct exec ${ct} -- rm -f /var/lib/client-versions/notice.json`)
