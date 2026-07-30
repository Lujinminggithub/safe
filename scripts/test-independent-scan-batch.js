const { build } = require('../src/electron/node_modules/esbuild')
const { mkdtempSync, rmSync } = require('fs')
const { tmpdir } = require('os')
const { join, resolve } = require('path')

async function main() {
  const temporary = mkdtempSync(join(tmpdir(), 'personalsafer-scan-pool-'))
  const output = join(temporary, 'pool.cjs')
  try {
    await build({ entryPoints: [resolve(__dirname, '../src/electron/main/modules/independent_task_pool.ts')], outfile: output, bundle: true, platform: 'node', format: 'cjs' })
    const { IndependentTaskPool } = require(output)
    const pool = new IndependentTaskPool(2)
    const executed = []
    const tasks = [
      pool.enqueue('sensitive.txt', async () => { executed.push('sensitive.txt'); throw new Error('blocked') }),
      pool.enqueue('clean.txt', async () => { executed.push('clean.txt'); return 'allow' }),
      pool.enqueue('sensitive-2.png', async () => { executed.push('sensitive-2.png'); return 'block' }),
    ]
    const settled = await Promise.allSettled(tasks)
    if (settled[0].status !== 'rejected') throw new Error('first blocked task did not reject in probe')
    if (settled[1].status !== 'fulfilled' || settled[1].value !== 'allow') throw new Error('clean file was not independently evaluated')
    if (settled[2].status !== 'fulfilled' || settled[2].value !== 'block') throw new Error('third file was not independently evaluated')
    if (executed.join(',') !== 'sensitive.txt,clean.txt,sensitive-2.png') throw new Error(`unexpected execution set: ${executed.join(',')}`)
    if (pool.status().active !== 0 || pool.status().queued !== 0) throw new Error('scan pool did not drain')
    console.log('Independent mixed-file scan batch gate passed.')
  } finally {
    rmSync(temporary, { recursive: true, force: true })
  }
}

main().catch((error) => { console.error(error); process.exit(1) })
