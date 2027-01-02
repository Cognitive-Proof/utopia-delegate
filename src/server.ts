import { MongoClient } from 'mongodb'

import { createApp } from './app'
import { loadConfig } from './config'

const config = await loadConfig()
const mongo = await new MongoClient(config.mongoUri).connect()
const { app, store, wallets } = await createApp({ config, db: mongo.db() })

// Expired documents are never used. This deletes them, on start too, for a service that scales to zero
const sweep = () => store.sweep().catch((error) => console.error('sweep failed:', error.message))
void sweep()
setInterval(sweep, 60_000).unref()

const server = app.listen(config.port, () => console.log(`Utopia Delegation Service on ${config.publicUrl} (listening on :${config.port}) as ${config.key.did}`))
wallets.attach(server)
const stop = () => {
  wallets.close()
  server.close(async () => {
    await mongo.close().catch(() => undefined)
    process.exit(0)
  })
  server.closeIdleConnections()
}
process.on('SIGTERM', stop)
process.on('SIGINT', stop)
