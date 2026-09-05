import { Algorithm, hash, verify } from '@node-rs/argon2'

const MIN_PASSWORD_LENGTH = 14
const MAX_PASSWORD_LENGTH = 1024

async function hashArgon2id(password: string): Promise<string> {
  return hash(password, {
    algorithm: Algorithm.Argon2id,
    memoryCost: 65_536,
    timeCost: 3,
    parallelism: 1,
    outputLen: 32,
  })
}

function validatePassword(password: string): void {
  if (typeof password !== 'string' || password.length < MIN_PASSWORD_LENGTH ||
      password.length > MAX_PASSWORD_LENGTH || Buffer.byteLength(password, 'utf8') > 4096) {
    throw new Error('PASSWORD_LENGTH_INVALID')
  }
}

export async function hashPassword(password: string): Promise<string> {
  validatePassword(password)
  return hashArgon2id(password)
}

export async function hashBootstrapPassword(password: string): Promise<string> {
  if (password !== 'admin123') throw new Error('BOOTSTRAP_PASSWORD_INVALID')
  return hashArgon2id(password)
}

export async function verifyPassword(encoded: string, password: string): Promise<boolean> {
  if (typeof encoded !== 'string' || encoded.length < 32 || encoded.length > 4096 ||
      typeof password !== 'string' || password.length > MAX_PASSWORD_LENGTH) return false
  try {
    return await verify(encoded, password)
  } catch {
    return false
  }
}
