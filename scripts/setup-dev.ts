// Makes .env for local runs, with new signing keys and a client secret. Never changes one that is there.
//   npm run setup
import { randomBytes, generateKeyPairSync } from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'

if (existsSync('.env')) {
  console.log('.env is there already: nothing changed')
  process.exit(0)
}
mkdirSync('.secrets', { recursive: true, mode: 0o700 })
for (const key of ['.secrets/service.pem', '.secrets/status.pem']) if (!existsSync(key)) writeFileSync(key, generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 })
const env = readFileSync('.env.example', 'utf8').replace(/^UTOPIA_ID_CLIENT_SECRET=$/m, `UTOPIA_ID_CLIENT_SECRET=${randomBytes(32).toString('base64url')}`)
writeFileSync('.env', env, { mode: 0o600 })
console.log('Made .env, and the keys in .secrets')
