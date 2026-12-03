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
//       <folder> holds one text file per language: en.txt (required), sv.txt, de.txt, …
//       --id     a whole number HIGHER than every notice published before (an app shows a
//                notice only if its id is higher than the last one it showed).
//       --days   how long the notice lives (1–365, default 30); after that every app ignores it.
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
const MAX_DOC_BYTES = 20 * 1024       // RelayNotice.MAX_DOC_BYTES
// RelayNotice.plain refuses these (and every control character but a line break).
const REFUSED = [[0x200b, 0x200b], [0x200e, 0x200f], [0x202a, 0x202e], [0x2066, 0x2069], [0xfeff, 0xfeff]]
// The two public keys the apps are built with (RelayNotice.PROD_KEY / DEV_KEY).
const PROD_PUBLIC = 'wOXTpt53ZkIziUC2_HpPpa50vCY-6yN2yeA43yG1V8A'
const DEV_PUBLIC = 'P6KongV4LmDFs_P7RDpaQI4EroiCjNtH56ojTS0j0OU'
const DEV_SEED_LABEL = 'run-dev-notice-key-v1'
const PKCS8_ED25519_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex')

const args = process.argv.slice(2)
const flag = (name) => args.includes(`--${name}`)
const opt = (name, fallback) => { const i = args.indexOf(`--${name}`); return i >= 0 ? args[i + 1] : fallback }
const die = (msg) => { console.error(`publish-notice: ${msg}`); process.exit(2) }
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

const doc = { notice: String(id), until: String(Math.floor(Date.now() / 1000) + days * 86_400) }
for (const f of readdirSync(dir).filter((f) => f.endsWith('.txt')).sort()) {
    const lang = f.slice(0, -4)
    if (!LANGS.includes(lang)) die(`${f}: not one of the app's languages (${LANGS.join(' ')})`)
    const text = readFileSync(join(dir, f), 'utf8').replace(/\r\n/g, '\n').trim()
    if (!text) die(`${f} is empty`)
    if ([...text].length > MAX_TEXT_CHARS) die(`${f}: ${[...text].length} characters, the window takes ${MAX_TEXT_CHARS}`)
    // The app's own rule (RelayNotice.plain): a text it would refuse is refused here, with the
    // place, instead of being signed and then dropped by every phone that picks that language.
    for (const ch of text) {
        const c = ch.codePointAt(0)
        if (c === 0x0a) continue
        if (c < 0x20 || (c >= 0x7f && c <= 0x9f) || REFUSED.some(([a, b]) => c >= a && c <= b)) {
            die(`${f}: character U+${c.toString(16).toUpperCase().padStart(4, '0')} is not shown by the app (control, direction-changing or invisible)`)
        }
    }
    doc[lang] = text
}
if (!doc.en) die('en.txt is required: it is what every language without its own text shows')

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
console.log(`lives until ${new Date(Number(doc.until) * 1000).toISOString().slice(0, 16)}Z; signed with the key whose public half is ${b64u(rawPublic(key))}`)
console.log(`written: ${out} (${file.length} bytes)\n`)
const ct = dev ? 111 : 103
console.log(`Publish, as root on the Proxmox node (${dev ? 'dev relay, CT 111' : 'PRODUCTION relay, CT 103'}); live within a minute:`)
// The file travels as base64 (letters, digits, + / =): nothing in it means anything to the two
// shells it passes through. The JSON itself has double quotes, which the node's shell would eat.
const b64 = Buffer.from(file, 'utf8').toString('base64')
console.log(`  pct exec ${ct} -- sh -c 'printf %s ${b64} | base64 -d > /var/lib/client-versions/notice.json && chmod 644 /var/lib/client-versions/notice.json'`)
console.log('Withdraw:')
console.log(`  pct exec ${ct} -- rm -f /var/lib/client-versions/notice.json`)
