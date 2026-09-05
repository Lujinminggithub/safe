const { strict: assert } = require('assert')
const { readFileSync, rmSync } = require('fs')
const { join, resolve } = require('path')
const { spawnSync } = require('child_process')
const { createCompiledModuleResolver } = require('./lib/compiled-module-path')

const root = resolve(__dirname, '..')
const electronRoot = join(root, 'src/electron')
const outputRoot = join(electronRoot, '.edr-ingestion-test-build')
const compiler = join(electronRoot, 'node_modules/typescript/bin/tsc')
const sources = [
  join(electronRoot, 'main/modules/edr_types.ts'),
  join(electronRoot, 'main/modules/edr_ingestion.ts'),
]
const compiledModule = createCompiledModuleResolver(outputRoot, electronRoot)

function compile() {
  rmSync(outputRoot, { recursive: true, force: true })
  const result = spawnSync(process.execPath, [
    compiler,
    '--target', 'ES2022',
    '--module', 'commonjs',
    '--moduleResolution', 'node',
    '--strict',
    '--skipLibCheck',
    '--rootDir', electronRoot,
    '--outDir', outputRoot,
    ...sources,
  ], { cwd: electronRoot, encoding: 'utf8' })
  if (result.status !== 0) throw new Error(`EDR ingestion compilation failed:\n${result.stdout}${result.stderr}`)
}

function main() {
  try {
    const broker = readFileSync(join(electronRoot, 'main/modules/system_broker.ts'), 'utf8')
    assert(broker.includes('drainEdrTransport'), 'broker does not drain the EDR V2 transport')
    assert(broker.includes("setCapability('event_transport'"), 'broker does not publish EDR transport health')
    compile()
    const { EdrIngestion } = require(compiledModule('main/modules/edr_ingestion.ts'))
    const ingestion = new EdrIngestion()

    assert.deepEqual(ingestion.accept({ sequence: '1' }), { accepted: true, lost: 0 })
    assert.deepEqual(ingestion.accept({ sequence: '2' }), { accepted: true, lost: 0 })
    assert.deepEqual(ingestion.accept({ sequence: '2' }), { accepted: false, lost: 0 })
    assert.deepEqual(ingestion.accept({ sequence: '4' }), { accepted: true, lost: 1 })
    assert.deepEqual(ingestion.accept({ sequence: 'broken' }), { accepted: false, lost: 0 })

    const degraded = ingestion.health({
      available: true,
      errorCode: 0,
      criticalDropped: '0',
      normalDropped: '3',
      criticalDepth: 0,
      normalDepth: 0,
      lastSequence: '4',
    })
    assert.equal(degraded.state, 'degraded')
    assert.equal(degraded.metrics.sequenceGaps, '1')
    assert.equal(degraded.metrics.duplicates, '1')
    assert.equal(degraded.metrics.malformed, '1')

    const active = new EdrIngestion().health({
      available: true,
      errorCode: 0,
      criticalDropped: '0',
      normalDropped: '0',
      criticalDepth: 0,
      normalDepth: 0,
      lastSequence: '0',
    })
    assert.equal(active.state, 'active')
    assert.equal(new EdrIngestion().health(null).state, 'unsupported')
    assert.equal(new EdrIngestion().health({ available: false, errorCode: 6 }).state, 'degraded')

    const malformed = new EdrIngestion()
    malformed.markMalformed()
    const malformedHealth = malformed.health({
      available: true,
      errorCode: 0,
      criticalDropped: '0',
      normalDropped: '0',
      criticalDepth: 0,
      normalDepth: 0,
    })
    assert.equal(malformedHealth.state, 'degraded')
    assert.equal(malformedHealth.metrics.malformed, '1')

    process.stdout.write('EDR ingestion tests passed.\n')
  } finally {
    rmSync(outputRoot, { recursive: true, force: true })
  }
}

main()
