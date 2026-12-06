#!/usr/bin/env node
// publish-theme — sign which runestone theme the apps show (the `theme` header on the relay's answer to GET /).
//
// The apps carry every look and layer; the relay only says which one to show, and an app
// believes it only if the signature verifies against the public key built into it
// (shared/src/commonMain/kotlin/com/vg/run/RunestoneThemes.kt, RelayTheme): release builds
// trust the PRODUCTION key, debug builds the DEV key. Same keys as the notice
// (publish-notice.mjs makes the production key with --keygen).
//
//   node scripts/notice/publish-theme.mjs --look <look> [--layers a,b] [--days 30] [--dev] [--out theme.json]
//       --look    default, winter or deep-winter.
//       --layers  what is put on top, with commas between: snowfall (falling snow, fits every
//                 look), lantern (snow lantern with a candle in it) and presents (Christmas
//                 presents round the foot of the stone) and lucia (a Lucia crown with
//                 burning candles on the stone, which the apps show on 13 December ONLY,
//                 however long the theme holds; debug builds show it every day); all three
//                 painted for deep-winter.
//       --days    how long the theme holds (1–365, default 30). After that every app goes back
//                 to the theme it was built with, also a phone that never reaches the relay again.
//       --dev     sign with the dev key (debug builds, dev relay).
//       Writes the file the relay serves and prints how to put it on a relay host.
//
// Back to the built-in theme: delete theme.json on the host (the command is printed too).
// An app older than a look shows its built-in theme; a layer an app does not know is left out.
import { createHash, createPrivateKey, createPublicKey, sign, verify } from 'node:crypto'
import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'

// RunestoneThemes.LOOKS / LAYER_LOOKS (RunestoneThemeAssetsTest holds these lists together).
const LOOKS = ['default', 'winter', 'deep-winter']
const LAYER_LOOKS = { snowfall: null, lantern: ['deep-winter'], presents: ['deep-winter'], lucia: ['deep-winter'] }
const MAX_DOC_BYTES = 2 * 1024        // RelayTheme.MAX_DOC_BYTES
// The two public keys the apps are built with (RelayNotice.PROD_KEY / DEV_KEY).
const PROD_PUBLIC = 'wOXTpt53ZkIziUC2_HpPpa50vCY-6yN2yeA43yG1V8A'
const DEV_PUBLIC = 'P6KongV4LmDFs_P7RDpaQI4EroiCjNtH56ojTS0j0OU'
const DEV_SEED_LABEL = 'run-dev-notice-key-v1'
const PKCS8_ED25519_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex')

const args = process.argv.slice(2)
const flag = (name) => args.includes(`--${name}`)
const die = (msg) => { console.error(`publish-theme: ${msg}`); process.exit(2) }
// An option that is written must have its value (as in publish-notice.mjs).
const opt = (name, fallback) => {
    const i = args.indexOf(`--${name}`)
    if (i < 0) return fallback
    const value = args[i + 1]
    if (value === undefined || value.startsWith('--')) die(`--${name} needs a value`)
    return value
}
const known = ['look', 'layers', 'days', 'dev', 'out', 'key']
for (const a of args) if (a.startsWith('--') && !known.includes(a.slice(2))) die(`unknown option ${a}`)
const b64u = (buf) => Buffer.from(buf).toString('base64url')
const rawPublic = (key) => createPublicKey(key).export({ type: 'spki', format: 'der' }).subarray(-32)
const devKey = () => createPrivateKey({
    key: Buffer.concat([PKCS8_ED25519_PREFIX, createHash('sha256').update(DEV_SEED_LABEL).digest()]), format: 'der', type: 'pkcs8',
})

const look = opt('look')
if (!look) die(`--look is needed: one of ${LOOKS.join(', ')}`)
if (!LOOKS.includes(look)) die(`no look "${look}"; the apps have: ${LOOKS.join(', ')}`)
const layers = (opt('layers', '') || '').split(',').filter((s) => s.length > 0)
for (const layer of layers) {
    if (!(layer in LAYER_LOOKS)) die(`no layer "${layer}"; the apps have: ${Object.keys(LAYER_LOOKS).join(', ')}`)
    const fits = LAYER_LOOKS[layer]
    if (fits && !fits.includes(look)) die(`the layer "${layer}" is painted for ${fits.join(', ')}, not for ${look}`)
}
if (new Set(layers).size !== layers.length) die('a layer is named twice')
const days = Number(opt('days', '30'))
if (!Number.isInteger(days) || days < 1 || days > 365) die('--days must be 1 to 365')
const dev = flag('dev')
const out = resolve(opt('out', 'theme.json'))
const keyFile = resolve(opt('key', join(process.env.RUN_SIGNING_DIR ?? join(homedir(), '.run-signing'), 'notice-ed25519.pem')))

const ends = String(Math.floor(Date.now() / 1000) + days * 86_400)
const doc = { theme: '1', ends, look }
if (layers.length) doc.layers = layers.join(',')
const docBytes = Buffer.from(JSON.stringify(doc), 'utf8')
if (docBytes.length > MAX_DOC_BYTES) die('the document is too large')

const key = dev ? devKey() : (existsSync(keyFile) ? createPrivateKey(readFileSync(keyFile)) : die(`no key at ${keyFile} (publish-notice.mjs --keygen makes it, or pass --dev)`))
const trusted = dev ? DEV_PUBLIC : PROD_PUBLIC
if (b64u(rawPublic(key)) !== trusted) die(`this key is not the one the ${dev ? 'debug' : 'store'} apps trust (${trusted}); nothing was written`)
const sig = sign(null, docBytes, key)
if (!verify(null, docBytes, createPublicKey(key), sig)) die('the signature does not verify (should not happen)')
const file = JSON.stringify({ v: 1, doc: b64u(docBytes), sig: b64u(sig) })
writeFileSync(out, file)

const ct = dev ? 111 : 103
console.log(`theme: ${look}${layers.length ? ` with ${layers.join(', ')}` : ''} (${dev ? 'DEV key: debug builds only' : 'PRODUCTION key'})`)
if (layers.includes('lucia')) console.log('lucia: the apps show the crown on 13 December only (by the phone\'s own calendar); debug builds show it every day')
console.log(`holds until ${new Date(Number(ends) * 1000).toISOString().slice(0, 16)}Z, then every app goes back to the theme it was built with`)
console.log(`written: ${out} (${file.length} bytes)\n`)
console.log(`Publish, as root on the Proxmox node (${dev ? 'dev relay, CT 111' : 'PRODUCTION relay, CT 103'}); live within a minute:`)
const b64 = Buffer.from(file, 'utf8').toString('base64')
console.log(`  pct exec ${ct} -- sh -c 'printf %s ${b64} | base64 -d > /var/lib/client-versions/theme.json && chmod 644 /var/lib/client-versions/theme.json'`)
console.log('Back to the built-in theme:')
console.log(`  pct exec ${ct} -- rm -f /var/lib/client-versions/theme.json`)
