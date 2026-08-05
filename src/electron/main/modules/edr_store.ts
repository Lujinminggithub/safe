import { appendFileSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import type { EdrFinding, EdrPolicy } from './edr_types'

export class EdrStore {
  private readonly journalPath: string
  private readonly policyPath: string
  private journalCount: number

  constructor(rootDirectory: string, private readonly maxFindings = 5000) {
    this.journalPath = join(rootDirectory, 'findings.jsonl')
    this.policyPath = join(rootDirectory, 'policy.json')
    mkdirSync(rootDirectory, { recursive: true })
    this.journalCount = this.loadFindings().length
  }

  loadFindings(): EdrFinding[] {
    if (!existsSync(this.journalPath)) return []
    const findings: EdrFinding[] = []
    for (const line of readFileSync(this.journalPath, 'utf8').split(/\r?\n/)) {
      if (!line.trim()) continue
      try {
        const finding = JSON.parse(line)
        if (finding && typeof finding.id === 'string' && typeof finding.ruleId === 'string') findings.push(finding)
      } catch {}
    }
    return findings.slice(-this.maxFindings)
  }

  appendFindings(findings: EdrFinding[]): void {
    if (!findings.length) return
    appendFileSync(this.journalPath, `${findings.map((item) => JSON.stringify(item)).join('\n')}\n`, 'utf8')
    this.journalCount += findings.length
    if (this.journalCount > this.maxFindings * 2) this.rewriteFindings(this.loadFindings())
  }

  clearFindings(): void {
    this.rewriteFindings([])
  }

  loadPolicy(): EdrPolicy | undefined {
    if (!existsSync(this.policyPath)) return undefined
    try {
      return JSON.parse(readFileSync(this.policyPath, 'utf8')) as EdrPolicy
    } catch {
      return undefined
    }
  }

  savePolicy(policy: EdrPolicy): void {
    this.atomicWrite(this.policyPath, `${JSON.stringify(policy, null, 2)}\n`)
  }

  private rewriteFindings(findings: EdrFinding[]): void {
    const bounded = findings.slice(-this.maxFindings)
    const content = bounded.length ? `${bounded.map((item) => JSON.stringify(item)).join('\n')}\n` : ''
    this.atomicWrite(this.journalPath, content)
    this.journalCount = bounded.length
  }

  private atomicWrite(path: string, content: string): void {
    mkdirSync(dirname(path), { recursive: true })
    const temporary = `${path}.${process.pid}.tmp`
    writeFileSync(temporary, content, 'utf8')
    renameSync(temporary, path)
  }
}
