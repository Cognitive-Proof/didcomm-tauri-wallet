// Can the wallet read the services' QR codes? They are dense: an invitation is a URL with a DID document in it. Draws a
// code as Utopia ID does (400 pixels on its page), then as a camera would see it, and has the wallet's own window scan it.
//   node src/qr.mjs            needs ffmpeg, utopia-id's node_modules, and `cargo build -p owt-wallet --example bridge`
import { spawn, execFileSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import path from 'node:path'

import { at } from './kit.mjs'
import { openWallet } from './wallet-window.mjs'

const require = createRequire(at('utopia-id/package.json'))
const QRCode = require('qrcode')
const { chromium } = require('playwright')
const dir = mkdtempSync(path.join(tmpdir(), 'owt-qr-'))
const service = spawn(process.execPath, [path.join(import.meta.dirname, 'service.mjs')], { stdio: ['pipe', 'pipe', 'ignore'] })
const { control } = await new Promise((resolve, reject) => {
  service.stdout.on('data', (d) => { for (const line of String(d).split('\n')) if (line.startsWith('{"ready"')) resolve(JSON.parse(line)) })
  service.once('exit', () => reject(new Error('the service did not start: is MongoDB there?')))
})
const { invitationUrl } = await fetch(`${control}/request`, {
  method: 'POST', headers: { 'content-type': 'application/json' },
  body: JSON.stringify({ query: [{ type: 'https://citizens.utopia-world.dev/credentials/CitizenCard/v1', reveal: [], reason: 'x' }] }),
}).then((r) => r.json())
const { modules, version } = QRCode.create(invitationUrl, { errorCorrectionLevel: 'L' })
console.log(`an invitation of ${invitationUrl.length} characters: QR version ${version}, ${modules.size} × ${modules.size} modules`)

const first = await chromium.launch()
const page = await first.newPage({ viewport: { width: 1000, height: 700 } })
const svg = await QRCode.toString(invitationUrl, { type: 'svg', margin: 2, errorCorrectionLevel: 'L' })
await page.setContent(`<body style="margin:0;background:#fff"><img width=400 height=400 src="data:image/svg+xml,${encodeURIComponent(svg)}">`)
const picture = async (name, scale) => {
  const p = await first.newPage({ viewport: { width: 420, height: 420 }, deviceScaleFactor: scale })
  await p.setContent(await page.content())
  await p.locator('img').screenshot({ path: path.join(dir, name) })
}
await picture('1x.png', 1)
await picture('2x.png', 2)
await first.close()

let failures = 0
const report = (what, ok, required) => {
  if (!ok && required) failures++
  console.log(`${ok ? 'reads  ' : 'CAN\'T  '} ${what}`)
}
try {
  {
    const { page, close } = await openWallet(chromium, { file: path.join(dir, 'image.owt') })
    for (const name of ['1x.png', '2x.png']) {
      const bytes = [...readFileSync(path.join(dir, name))]
      const text = await page.evaluate((b) => window.__TAURI__.core.invoke('scan_image', new Uint8Array(b)), bytes)
      report(`a screenshot of the code at ${name.slice(0, 2)}`, text === invitationUrl, true)
    }
    await close()
  }
  // A camera: the code fills `fill` of the frame's height, a little turned, blurred and noisy, on a grey desk
  for (const [width, height, fill, blur, required] of [[1920, 1080, 0.85, 0.8, true], [1920, 1080, 0.6, 0.8, true], [1280, 720, 0.85, 0.6, true], [1280, 720, 0.6, 0.6, false], [640, 480, 0.9, 0.4, false]]) {
    const size = Math.round(height * fill)
    const video = path.join(dir, 'camera.y4m')
    const filter = `[1]scale=${size}:${size}:flags=area,rotate=0.05:ow=rotw(0.05):oh=roth(0.05):c=white[c];[0][c]overlay=(W-w)/2:(H-h)/2,gblur=${blur},eq=contrast=0.75,noise=alls=8:allf=t,format=yuv420p`
    execFileSync('ffmpeg', ['-v', 'error', '-y', '-f', 'lavfi', '-i', `color=0x888888:s=${width}x${height}:r=10:d=1`, '-loop', '1', '-t', '1', '-i', path.join(dir, '2x.png'), '-filter_complex', filter, '-t', '1', video])
    const { page, close } = await openWallet(chromium, { file: path.join(dir, `camera-${width}-${fill}.owt`), camera: video })
    await page.locator('.tab[data-tab=inbox]').click()
    // What the scanner finds, without following it
    await page.evaluate(() => { openOfferLink = async (link) => { window.found = link } })
    await page.getByRole('button', { name: 'Scan QR code' }).click()
    const read = await page.waitForFunction(() => window.found, null, { timeout: 8000 }).then((h) => h.jsonValue(), () => null)
    report(`a ${width} × ${height} camera, the code ${Math.round(fill * 100)}% of its height (${(size / (modules.size + 4)).toFixed(1)} pixels a module)`, read === invitationUrl, required)
    await close()
  }
} finally {
  service.stdin.end()
  rmSync(dir, { recursive: true, force: true })
}
process.exit(failures ? 1 : 0)
