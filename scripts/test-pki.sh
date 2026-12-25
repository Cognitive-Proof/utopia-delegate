#!/usr/bin/env bash
# Throwaway certificates for tests, in the folder given: a claim signer (claim.pem, claim.key) and a time-stamping
# authority (tsa.pem, tsa.key, tsa.cnf). Never for anything real.
set -euo pipefail
cd "$1"
OPENSSL="${OPENSSL:-openssl}"
DAYS="${DAYS:-20}"

cat > ext.cnf <<'EOF'
[req]
distinguished_name = dn
[dn]
[ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
[claim]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
# The last is for validators that know neither of the others
extendedKeyUsage = 1.3.6.1.4.1.62558.2.1,1.3.6.1.5.5.7.3.36,emailProtection
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
[tsa]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = critical,timeStamping
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
EOF
key() { "$OPENSSL" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:named_curve -out "$1.key"; }
key ca
"$OPENSSL" req -x509 -sha256 -new -key ca.key -days "$((DAYS + 10))" -subj "/O=Utopia Delegate test/CN=Test root" -config ext.cnf -extensions ca -out ca.pem
serial=1
for name in claim tsa; do
  key "$name"
  "$OPENSSL" req -new -sha256 -key "$name.key" -subj "/O=Utopia Delegate test/CN=Test $name" -config ext.cnf -out "$name.csr"
  serial=$((serial + 1))
  "$OPENSSL" x509 -req -sha256 -in "$name.csr" -CA ca.pem -CAkey ca.key -set_serial "$serial" -days "$DAYS" -extfile ext.cnf -extensions "$name" -out "$name.leaf"
  cat "$name.leaf" ca.pem > "$name.pem"
done
cat > tsa.cnf <<EOF
[tsa]
default_tsa = t
[t]
serial = $PWD/tsa.serial
signer_cert = $PWD/tsa.leaf
certs = $PWD/ca.pem
signer_key = $PWD/tsa.key
signer_digest = sha256
default_policy = 1.2.3.4.1
digests = sha256
accuracy = secs:1
EOF
echo 01 > tsa.serial
