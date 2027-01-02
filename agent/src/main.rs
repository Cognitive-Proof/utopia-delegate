//! An example agent. It has a key of its own, and signs files for a person who gave it a permission (a ZCAP).
//!
//!   utopia-agent key <key file>                      makes the key if there is none; prints the agent's ID
//!   utopia-agent sign <in> <out> --key <key file> --permission <link or file> --service <origin>
//!                     --cert <chain.pem> --cert-key <key.pem> [--role cawg.editor]
//!   utopia-agent check <file> --trust <did> [--service <origin>]   what c2pa-rs says of a file, as JSON
//!
//! `--cert` is the claim signer: the software's own C2PA certificate (ES256), as any C2PA file needs. The identity
//! assertion beside it is what says "Alice, via this agent". `check --service` fetches a did:web document from there
//! instead of its own host, for local runs.

mod proof;

use std::collections::HashMap;
use std::io::{Cursor, Read};
use std::path::Path;

use anyhow::{anyhow, bail, Context as _, Result};
use base64::{prelude::BASE64_STANDARD, Engine};
use c2pa::http::{HttpResolverError, SyncHttpResolver};
use c2pa::identity::builder::{CredentialHolder, IdentityAssertionBuilder, IdentityAssertionSigner, IdentityBuilderError};
use c2pa::identity::SignerPayload;
use c2pa::{Builder, BuilderIntent, Context, Reader, SigningAlg};
use serde_json::{json, Value};

use proof::{context, now, AgentKey};

const ICA: &str = "cawg.identity_claims_aggregation";

fn main() -> Result<()> {
    let mut words = vec![];
    let mut options = HashMap::new();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.strip_prefix("--") {
            Some(name) => {
                let value = args.next().with_context(|| format!("--{name} needs a value"))?;
                options.insert(name.to_string(), value);
            }
            None => words.push(arg),
        }
    }
    let option = |name: &str| options.get(name).with_context(|| format!("--{name} is missing"));
    match words.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["key", file] => {
            println!("{}", AgentKey::open_or_make(Path::new(file))?.did());
            Ok(())
        }
        ["sign", input, output] => sign(
            Path::new(input),
            Path::new(output),
            AgentKey::open(Path::new(option("key")?))?,
            read_permission(option("permission")?)?,
            option("service")?,
            &std::fs::read_to_string(option("cert")?)?,
            &std::fs::read_to_string(option("cert-key")?)?,
            options.get("role").map(String::as_str),
        ),
        ["check", file] => check(Path::new(file), option("trust")?, options.get("service")),
        _ => bail!("usage: utopia-agent key | sign | check (see the top of agent/src/main.rs)"),
    }
}

fn read_permission(place: &str) -> Result<Value> {
    let text = if place.starts_with("https://") || place.starts_with("http://") {
        ureq::get(place).call()?.body_mut().read_to_string()?
    } else {
        std::fs::read_to_string(place)?
    };
    Ok(serde_json::from_str(&text)?)
}

/// Asks the service for the identity signature, partway through c2pa-rs building the manifest.
struct Delegate {
    key: AgentKey,
    permission: Value,
    service: String,
}

impl Delegate {
    fn invocation(&self, payload: &SignerPayload) -> Result<Value> {
        // As in section 8.1.2.6 of the Identity Assertion: the same names, with byte strings in base64
        let references: Vec<Value> = payload
            .referenced_assertions
            .iter()
            .map(|reference| {
                let mut out = json!({ "url": reference.url(), "hash": BASE64_STANDARD.encode(reference.hash()) });
                if let Some(alg) = reference.alg() {
                    out["alg"] = json!(alg);
                }
                out
            })
            .collect();
        let role = payload.roles.first().context("no role")?;
        let document = json!({
            "@context": context(),
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "type": "CawgSignerPayloadInvocation",
            "c2paAsset": { "referenced_assertions": references, "sig_type": payload.sig_type, "role": payload.roles },
        });
        self.key.prove(
            document,
            json!({
                "proofPurpose": "capabilityInvocation",
                "invocationTarget": self.permission["invocationTarget"],
                "capabilityAction": role,
                "capability": self.permission,
            }),
            &now()?,
        )
    }

    fn ask(&self, payload: &SignerPayload) -> Result<Vec<u8>> {
        let body = json!({ "invocation": self.invocation(payload)? });
        let mut response = ureq::post(format!("{}/api/credentials", self.service.trim_end_matches('/')))
            .config()
            .http_status_as_error(false)
            .build()
            .send_json(&body)?;
        if !response.status().is_success() {
            let answer: Value = response.body_mut().read_json().unwrap_or_default();
            bail!("{}: {}", answer["error"].as_str().unwrap_or("refused"), answer["message"].as_str().unwrap_or("no reason given"));
        }
        Ok(response.body_mut().read_to_vec()?)
    }
}

impl CredentialHolder for Delegate {
    fn sig_type(&self) -> &'static str {
        ICA
    }

    /// Room for the credential with the evidence in it, and the time stamp with its certificates.
    fn reserve_size(&self) -> usize {
        24 * 1024
    }

    fn sign(&self, payload: &SignerPayload) -> Result<Vec<u8>, IdentityBuilderError> {
        self.ask(payload).map_err(|error| IdentityBuilderError::SignerError(format!("the delegation service refused: {error:#}")))
    }
}

#[allow(clippy::too_many_arguments)]
fn sign(input: &Path, output: &Path, key: AgentKey, permission: Value, service: &str, cert: &str, cert_key: &str, role: Option<&str>) -> Result<()> {
    let granted = permission["allowedAction"][0].as_str().context("the permission has no role")?.to_string();
    let role = role.unwrap_or(&granted).to_string();
    let ai = permission["caveat"][0]["delegateType"] == "cawg.ai_agent";
    let format = c2pa::format_from_path(input).context("unknown kind of file")?;

    let action = if ai { json!({ "action": "c2pa.edited", "digitalSourceType": "http://cv.iptc.org/newscodes/digitalsourcetype/compositeWithTrainedAlgorithmicMedia" }) } else { json!({ "action": "c2pa.edited" }) };
    let definition = json!({
        "claim_generator_info": [{ "name": "Utopia example agent", "version": env!("CARGO_PKG_VERSION") }],
        // `created`: c2pa-rs then puts its `c2pa.opened` at the front of this list. Otherwise it goes in a second
        // actions assertion, and the first one doesn't start with it, as C2PA requires
        "assertions": [{ "label": "c2pa.actions", "created": true, "data": { "actions": [action] } }],
    });
    let mut builder = Builder::from_context(Context::new()).with_definition(definition.to_string().as_str())?;
    builder.set_intent(BuilderIntent::Edit);

    let claim_signer = c2pa_raw_crypto::signer_from_private_key(cert_key.as_bytes(), SigningAlg::Es256).map_err(|error| anyhow!("{error}"))?;
    let mut signer = IdentityAssertionSigner::new(claim_signer, pem_to_der(cert)?);
    let mut identity = IdentityAssertionBuilder::for_credential_holder(Delegate { key, permission, service: service.to_string() });
    identity.add_referenced_assertions(&["c2pa.actions", "c2pa.actions.v2"]);
    identity.add_roles(&[&role]);
    signer.add_identity_assertion(identity);

    // Written only when everything worked
    let mut signed = Cursor::new(vec![]);
    builder.sign(&signer, &format, &mut Cursor::new(std::fs::read(input)?), &mut signed)?;
    std::fs::write(output, signed.into_inner())?;
    Ok(())
}

fn pem_to_der(pem: &str) -> Result<Vec<Vec<u8>>> {
    let (begin, end) = ("-----BEGIN CERTIFICATE-----", "-----END CERTIFICATE-----");
    let ders = pem
        .split(begin)
        .skip(1)
        .map(|part| {
            let body: String = part.split(end).next().unwrap_or_default().split_whitespace().collect();
            Ok(BASE64_STANDARD.decode(body)?)
        })
        .collect::<Result<Vec<_>>>()?;
    if ders.is_empty() {
        bail!("no certificates");
    }
    Ok(ders)
}

/// Fetches DID documents, from `service` if one is given.
struct Fetch {
    service: Option<String>,
}

impl SyncHttpResolver for Fetch {
    fn http_resolve(&self, request: http::Request<Vec<u8>>) -> Result<http::Response<Box<dyn Read>>, HttpResolverError> {
        let url = match &self.service {
            Some(service) => format!("{}{}", service.trim_end_matches('/'), request.uri().path()),
            None => request.uri().to_string(),
        };
        let response = ureq::get(url).call().map_err(|error| HttpResolverError::Other(Box::new(error)))?;
        let (parts, body) = response.into_parts();
        Ok(http::Response::from_parts(parts, Box::new(body.into_reader()) as Box<dyn Read>))
    }
}

fn check(file: &Path, trust: &str, service: Option<&String>) -> Result<()> {
    let settings = json!({ "trust": { "anchors": [{ "trust_anchors": "", "trust_kind": "cawg", "trusted_ica_issuers": [trust] }] } });
    let context = Context::new().with_settings(settings)?.with_resolver(Fetch { service: service.cloned() });
    let reader = Reader::from_context(context).with_file(file)?;
    println!("{}", reader.json());
    Ok(())
}
