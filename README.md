# Utopia Delegation Service

Lets a person allow an agent to sign C2PA files for them. It is phase 6 of the
[Utopia plan](https://github.com/Cognitive-Proof/utopia-world/blob/main/PLAN.md). Utopia is a fictional country: this
is for testing.

It has two jobs:

- **The delegation page.** Alice says which agent, in which role, for how long, and shows her Citizen Card. Her browser
  makes a key in memory, signs the permission (a [ZCAP](https://w3id.org/zcap/)) with it, and drops it. One key for each
  permission; it is never stored or sent.
- **Or her wallet.** She scans a code instead, and her wallet signs the permission with what she has in it: the
  `zcap` form of CAWG Sign-off 1.0, draft revision 3
  ([did-com-o-tron](https://github.com/Cognitive-Proof/did-com-o-tron/blob/main/docs/protocols/cawg-zcap-delegation-1.0.md)),
  over DIDComm v2 on a WebSocket. She answers with her Citizen Card, and chooses whether files say her name. The first
  time she uses a card she signs in here with it too, so that this page can list and revoke what she gave.
- **The identity aggregator.** It keeps the link between that key and Alice. When the agent signs a file, it asks here
  for an identity claims aggregation (ICA) credential, which says that Alice signed, through this agent, and holds the
  proof: her permission, and the agent's use of it for that one file.

## Run it

Needs Node 24, Docker, and (for the agent) Rust.

```bash
npm install
npm run setup      # .env, and a signing key
npm run db         # MongoDB on 127.0.0.1:27110
npm run fake-id    # in another terminal: a stand-in for Utopia ID, where anyone can be anyone
npm run dev        # http://localhost:4110
```

Then an agent can sign. It needs a C2PA claim-signing certificate (ES256) of its own, as any C2PA software does;
`scripts/test-pki.sh <folder>` makes one for tests.

```bash
npm run build:agent
agent/target/debug/utopia-agent key agent.key      # prints the agent's ID, for the page
agent/target/debug/utopia-agent sign in.png out.png --key agent.key --permission <the link from the page> \
  --service http://localhost:4110 --cert claim.pem --cert-key claim.key
agent/target/debug/utopia-agent check out.png --trust did:web:delegate.utopia-world.dev --service http://localhost:4110
```

## Tests

`npm test`. They need the database, and OpenSSL 3 (not macOS's LibreSSL) as a time-stamping authority. Those with real
files need the agent built, and are skipped without it; those of the page need `npx playwright install chromium`.

| File | What |
| --- | --- |
| `test/zcap.test.ts` | the rules for permissions, and the CAWG proposal's own signed examples |
| `test/service.test.ts` | the service over HTTP |
| `test/file.test.ts` | the agent signs real files, and `c2pa-rs` checks them |
| `test/wallet.test.ts` | giving a permission from a wallet, over DIDComm |
| `test/page.test.ts` | the page in Chromium |
| `test/real-id.test.ts` | signing in with the real Utopia ID code; only with `UTOPIA_ID_DIR=../utopia-id` |

The real wallet is tested against this service from its own repository: Open_Wallet_Tauri,
`crates/owt-holder/tests/delegation_interop.rs`.

## For an agent

| | |
| --- | --- |
| `/?agent=did:key:…&name=…&type=cawg.ai_agent&role=cawg.editor` | the page, filled in: send people here |
| `GET /delegations/{uuid}` | the permission |
| `POST /api/credentials` `{"invocation": …}` | the `signature` of the `cawg.identity` assertion (a COSE_Sign1), or `{"error": "cawg.delegation.…"}` |
| `GET /status/1` | the Bitstring Status List: what has been revoked |
| `GET /status/did.json` | the DID document of `did:web:<host>:status`, which signs that list and nothing else |
| `GET /.well-known/did.json` | the service's DID document |

The invocation must be made at the moment of signing: it is refused after two minutes.

## For a validator

`c2pa-rs` checks the credential, its time stamp, and that its issuer is trusted. It doesn't know about delegations: a
file passes without them being looked at. So the Verifier must also:

1. take `evidence[0].invocation` and run `checkEvidence` ([src/zcap/profile.ts](src/zcap/profile.ts)) with the signer
   payload, the credential's subject and the time in the stamp. In c2pa-rs's report the payload is `c2paAsset`, with
   hashes as lists of numbers: turn them into base64 first;
2. check that the permission's `statusListIssuer` is on the host of the credential's issuer;
3. show both names: "Alice Example, through Example Editing Agent (AI agent)". Someone who gave a permission without
   their name has an identity of type `dev.utopia-world.pseudonym`, which has none.

Revoking stops new signatures. Files signed before stay valid.

The [Utopia Verifier](https://github.com/Cognitive-Proof/utopia-verifier) does both.

## Deploy it

`docker build -t utopia-delegate .` makes the image. It listens on 8080, answers `GET /health`, and keeps everything in
MongoDB, or Firestore's MongoDB compatibility. In production:

| | |
| --- | --- |
| `PUBLIC_URL` | its origin, https. The DID is `did:web:` and this host, so it can't move |
| `MONGODB_URI` | the database |
| `SIGNING_KEY_FILE` | an Ed25519 key (PKCS#8 PEM), mounted as a secret. **Never replace or lose it**: validators read only the current key, so every file signed before would stop verifying |
| `STATUS_KEY_FILE` | another Ed25519 key, for the status list alone |
| `VERIFIER_URL` | who checks the cards that wallets show: `POST /verify` of Utopia's credential verifier |
| `UTOPIA_ID_URL`, `UTOPIA_ID_CLIENT_ID`, `UTOPIA_ID_CLIENT_SECRET` | Utopia ID, where the redirect URI `PUBLIC_URL/callback` and the scopes `openid profile card_key` are registered |
| `TIME_STAMP_URL` | an RFC 3161 time-stamping authority |

`deploy/phase4/deploy.sh delegate` in [utopia-world](https://github.com/Cognitive-Proof/utopia-world) puts it on Cloud
Run, after `deploy/phase4/deploy.sh id`.

## What it trusts and keeps

- **Utopia ID** checks the Citizen Card, every time, and tells this service the name on it and an identifier made for
  this service alone, and which key the card belongs to. On that path the service never sees the card. It does have to trust
  Utopia ID.
- **A wallet** shows this service its card, with only the name on it. The credential verifier checks it then, and again
  each time the agent signs: a revoked card's permissions stop working. Certificates are not taken yet.
- **Kept:** each permission, with that identifier and name, until 30 days after it ends. Then the link between the key
  and the person is deleted. Files keep what they say. For permissions given in a wallet also the card as it was shown and
  the messages with the wallet, as long; which card key belongs to which identifier; and a hash of each key ever used for one
  permission, so that none is taken twice.
- **Public:** anyone with a signed file sees the permission, and the person's name unless they chose otherwise in their
  wallet. Files under one permission can always be linked. The service can't be asked for all of
  a person's permissions, except by that person.
- **The agent's name** is what the person was told. Nobody checks it.

## Licence

Apache-2.0: see [LICENSE](LICENSE).
