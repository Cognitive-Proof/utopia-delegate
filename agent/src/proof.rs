//! The agent's key, a did:key, and `eddsa-jcs-2022` proofs with it: as `src/zcap/proof.ts` has them.

use std::io::Write;
use std::path::Path;

use anyhow::{Context as _, Result};
use base64::{prelude::BASE64_STANDARD, Engine};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub fn context() -> Value {
    json!(["https://w3id.org/zcap/v1", "https://w3id.org/security/data-integrity/v2", "https://cawg.io/identity/1.5/delegation/context/", "https://cawg.io/delegation/status/v3"])
}

pub fn now() -> Result<String> {
    let now = time::OffsetDateTime::now_utc().replace_nanosecond(0)?;
    Ok(now.format(&time::format_description::well_known::Rfc3339)?)
}

pub struct AgentKey(SigningKey);

impl AgentKey {
    pub fn open(file: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(file).with_context(|| format!("no key in {}", file.display()))?;
        let secret: [u8; 32] = BASE64_STANDARD.decode(text.trim())?.try_into().ok().context("not a key file")?;
        Ok(Self(SigningKey::from_bytes(&secret)))
    }

    pub fn open_or_make(file: &Path) -> Result<Self> {
        if file.exists() {
            return Self::open(file);
        }
        let key = SigningKey::generate(&mut rand_core::OsRng);
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        options.open(file)?.write_all(BASE64_STANDARD.encode(key.to_bytes()).as_bytes())?;
        Ok(Self(key))
    }

    fn multikey(&self) -> String {
        let mut bytes = vec![0xed, 0x01];
        bytes.extend_from_slice(self.0.verifying_key().as_bytes());
        format!("z{}", bs58::encode(bytes).into_string())
    }

    pub fn did(&self) -> String {
        format!("did:key:{}", self.multikey())
    }

    /// `document` with a proof; `extra` is the rest of the proof, with its purpose.
    pub fn prove(&self, mut document: Value, extra: Value, created: &str) -> Result<Value> {
        let mut proof = json!({
            "@context": document["@context"],
            "type": "DataIntegrityProof",
            "cryptosuite": "eddsa-jcs-2022",
            "created": created,
            "verificationMethod": format!("{}#{}", self.did(), self.multikey()),
        });
        for (name, value) in extra.as_object().context("not an object")? {
            proof[name] = value.clone();
        }
        let hash = |value: &Value| -> Result<Vec<u8>> { Ok(Sha256::digest(serde_json_canonicalizer::to_vec(value)?).to_vec()) };
        let signature = self.0.sign(&[hash(&proof)?, hash(&document)?].concat());
        proof["proofValue"] = json!(format!("z{}", bs58::encode(signature.to_bytes()).into_string()));
        document["proof"] = proof;
        Ok(document)
    }
}
