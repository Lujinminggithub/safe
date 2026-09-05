const { existsSync } = require('node:fs')
const { isAbsolute, relative, resolve, sep } = require('node:path')

function createCompiledModuleResolver(outputRoot, sourceRoot) {
  const resolvedOutputRoot = resolve(outputRoot)
  const resolvedSourceRoot = resolve(sourceRoot)

  return function compiledModule(sourcePath) {
    const resolvedSourcePath = resolve(resolvedSourceRoot, sourcePath)
    const sourceRelativePath = relative(resolvedSourceRoot, resolvedSourcePath)
    if (!sourceRelativePath || isAbsolute(sourceRelativePath)
      || sourceRelativePath === '..' || sourceRelativePath.startsWith(`..${sep}`)) {
      throw new Error(`COMPILED_MODULE_SOURCE_OUTSIDE_ROOT: source=${resolvedSourcePath} root=${resolvedSourceRoot}`)
    }
    if (!/\.(?:cts|mts|ts|tsx)$/iu.test(sourceRelativePath)) {
      throw new Error(`COMPILED_MODULE_SOURCE_EXTENSION_INVALID: source=${resolvedSourcePath}`)
    }

    const emittedRelativePath = sourceRelativePath.replace(/\.(?:cts|mts|ts|tsx)$/iu, '.js')
    const emittedPath = resolve(resolvedOutputRoot, emittedRelativePath)
    const emittedFromRoot = relative(resolvedOutputRoot, emittedPath)
    if (isAbsolute(emittedFromRoot) || emittedFromRoot === '..' || emittedFromRoot.startsWith(`..${sep}`)) {
      throw new Error(`COMPILED_MODULE_OUTPUT_OUTSIDE_ROOT: expected=${emittedPath} root=${resolvedOutputRoot}`)
    }
    if (!existsSync(emittedPath)) {
      throw new Error(`COMPILED_MODULE_NOT_FOUND: source=${resolvedSourcePath} expected=${emittedPath}`)
    }
    return emittedPath
  }
}

module.exports = { createCompiledModuleResolver }
