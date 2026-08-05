import { appendFileSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import type { EdrFinding, EdrPolicy } from './edr_types'
import { EdrEngine } from './edr_engine'

export class EdrStore {
  private readonly journalPath: string
  private readonly policyPath: string
  private readonly policyBackupPath: string
  private journalCount: number
  private policyLoadWarning = ''

  constructor(rootDirectory: string, private readonly maxFindings = 5000) {
    this.journalPath = join(rootDirectory, 'findings.jsonl')
    this.policyPath = join(rootDirectory, 'policy.json')
    this.policyBackupPath = join(rootDirectory, 'policy.backup.json')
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
    this.policyLoadWarning = ''
    const paths = [this.policyPath, this.policyBackupPath]
    const existing = paths.filter(existsSync)
    if (!existing.length) return undefined
    const valid: Array<{ path: string; policy: EdrPolicy }> = []
    for (const path of existing) {
      try {
        const policy = new EdrEngine({ policy: JSON.parse(readFileSync(path, 'utf8')) as EdrPolicy }).getPolicy()
        valid.push({ path, policy })
      } catch {}
    }
    if (!valid.length) throw new Error('EDR_POLICY_CORRUPT')
    valid.sort((left, right) => right.policy.policyGeneration - left.policy.policyGeneration)
    if (valid[0].path !== this.policyPath || valid.length !== existing.length) this.policyLoadWarning = 'Recovered EDR policy from a valid redundant copy'
    return valid[0].policy
  }

  savePolicy(policy: EdrPolicy): void {
    const content = `${JSON.stringify(policy, null, 2)}\n`
    this.atomicWrite(this.policyBackupPath, content)
    this.atomicWrite(this.policyPath, content)
  }

  getPolicyLoadWarning(): string {
    return this.policyLoadWarning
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
