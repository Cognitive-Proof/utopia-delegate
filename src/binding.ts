// What the temporary key signs to show that whoever is signed in holds it. The page and the service build the same text.
import { type Bytes, jcs, utf8 } from './zcap/proof'

export const bindingMessage = (about: { service: string; challenge: string; principal: string; delegation: string }): Bytes => utf8(`utopia-delegate-binding:${jcs(about)}`)
