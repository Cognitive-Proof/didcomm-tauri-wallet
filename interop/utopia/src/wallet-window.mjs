// The wallet app's own window, in a browser: apps/wallet/src-tauri/examples/bridge.rs, with a new wallet in it.
import { spawn } from 'node:child_process'
import { existsSync } from 'node:fs'
import path from 'node:path'

const BRIDGE = path.resolve(import.meta.dirname, '../../../target/debug/examples/bridge')

/** Opens a new wallet in `file`. `env` is the app's (OWT_HOSTS, OWT_BIND); `camera` a .y4m the camera shows. */
export async function openWallet(chromium, { file, env = {}, camera }) {
  if (!existsSync(BRIDGE)) throw new Error('run: cargo build -p owt-wallet --example bridge')
  const child = spawn(BRIDGE, { stdio: ['pipe', 'pipe', 'inherit'], env: { PATH: process.env.PATH, HOME: process.env.HOME, OWT_WALLET: file, OWT_PICKUP_SECONDS: '1', ...env } })
  const url = await new Promise((resolve, reject) => {
    child.stdout.on('data', (d) => { if (String(d).includes('"ready"')) resolve(JSON.parse(String(d)).url) })
    child.once('exit', () => reject(new Error('the wallet did not start')))
  })
  const browser = await chromium.launch({ args: ['--use-fake-ui-for-media-stream', '--use-fake-device-for-media-stream', ...(camera ? [`--use-file-for-fake-video-capture=${camera}`] : [])] })
  const page = await (await browser.newContext({ viewport: { width: 1000, height: 1000 }, permissions: ['camera'] })).newPage()
  page.on('pageerror', (e) => console.error('window:', e.message))
  await page.goto(url)
  await page.locator('#lock-passphrase').fill('only for this test run')
  await page.locator('#lock-submit').click()
  await page.locator('#app').waitFor()
  return {
    page,
    invoke: (command, args = {}) => page.evaluate(([c, a]) => window.__TAURI__.core.invoke(c, a), [command, args]),
    async close() {
      await browser.close()
      child.stdin.end()
    },
  }
}
