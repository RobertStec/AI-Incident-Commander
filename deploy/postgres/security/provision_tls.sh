#!/usr/bin/env bash
# Provision PostgreSQL TLS candidates for local development only.
# Activation, container permissions and reload are separate operations.
set -euo pipefail
umask 077
export LC_ALL=C

fail() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 1
}

usage() {
    printf 'Usage: %s (--issue | --rotate) [--days N]\n' "${0##*/}"
    printf 'N: 1-365; default: 365. No active files are replaced.\n'
}

mode=''
days=365
days_seen=false
while (( $# > 0 )); do
    case "$1" in
        --issue|--rotate)
            [[ -z "$mode" ]] || fail 'Specify exactly one operation.'
            mode=$1
            shift
            ;;
        --days)
            [[ "$days_seen" == false && $# -ge 2 ]] || fail 'Specify --days once with a value.'
            [[ "$2" =~ ^[1-9][0-9]{0,2}$ ]] || fail 'Invalid validity period.'
            days=$2
            (( days <= 365 )) || fail 'Validity must not exceed 365 days.'
            days_seen=true
            shift 2
            ;;
        --help)
            usage
            exit 0
            ;;
        *) fail 'Unknown argument.' ;;
    esac
done
[[ -n "$mode" ]] || { usage >&2; exit 1; }

for command in openssl flock stat mktemp; do
    command -v "$command" >/dev/null || fail "Required command not found: $command"
done

: "${HOME:?HOME must be set}"
base="$HOME/.config/ai-incident-commander"
ca_cert="$base/keycloak/pki/dev-ca.crt"
ca_key="$base/keycloak/pki/dev-ca.key"
pki_dir="$base/postgres/pki"

[[ -f "$ca_cert" && ! -L "$ca_cert" ]] || fail 'CA certificate missing or not a regular file.'
[[ -f "$ca_key" && ! -L "$ca_key" ]] || fail 'CA key missing or not a regular file.'
[[ "$(stat -c '%u:%a' -- "$ca_key")" == "$(id -u):600" ]] || fail 'CA key must be owned by the current user with mode 0600.'

# Validate the CA before creating any server material.
openssl verify -no-CApath -no-CAstore -CAfile "$ca_cert" -check_ss_sig "$ca_cert"
openssl x509 -in "$ca_cert" -noout -ext basicConstraints | grep -Fq 'CA:TRUE' || fail 'Certificate is not a CA.'
openssl x509 -in "$ca_cert" -noout -ext keyUsage | grep -Fq 'Certificate Sign' || fail 'CA cannot sign certificates.'
# Allow a small issuance margin so the leaf never outlives the CA.
openssl x509 -in "$ca_cert" -noout -checkend "$((days * 86400 + 300))" || fail 'CA validity is too short.'
ca_cert_pub=$(openssl x509 -in "$ca_cert" -noout -pubkey)
ca_key_pub=$(openssl pkey -in "$ca_key" -pubout)
[[ "$ca_cert_pub" == "$ca_key_pub" ]] || fail 'CA certificate and key do not match.'

mkdir -p -- "$pki_dir"
[[ ! -L "$pki_dir" && "$(stat -c '%u:%a' -- "$pki_dir")" == "$(id -u):700" ]] || fail 'PKI directory must be owned by the current user with mode 0700.'

# Serialize issuance/rotation on this host. Never remove the lock file.
exec 9>"$pki_dir/.provision.lock"
flock -n 9 || fail 'Another provisioning operation is in progress.'

shopt -s nullglob
releases=("$pki_dir"/release-*)
for release in "${releases[@]}"; do
    [[ -d "$release" && ! -L "$release" && -f "$release/server.crt" && -f "$release/server.key" ]] || fail 'Incomplete or invalid existing release; inspect manually.'
done
if [[ "$mode" == --issue ]]; then
    (( ${#releases[@]} == 0 )) || fail 'A release already exists; use --rotate explicitly.'
else
    (( ${#releases[@]} > 0 )) || fail 'No existing release; use --issue first.'
fi
# Protect material created manually with the earlier flat layout.
for legacy in "$pki_dir/server.crt" "$pki_dir/server.key"; do
    [[ ! -e "$legacy" && ! -L "$legacy" ]] || fail 'Flat-layout TLS material exists; inspect manually.'
done

stage=$(mktemp -d "$pki_dir/.staging.XXXXXXXX")
cleanup() {
    if [[ -n "$stage" ]]; then
        rm -rf -- "$stage"
    fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

cat > "$stage/extensions.cnf" <<'CONFIG'
[postgres_server]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
subjectAltName = @names

[names]
DNS.1 = postgres
DNS.2 = localhost
IP.1 = 127.0.0.1
CONFIG

openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 \
    -out "$stage/server.key"
openssl req -new -sha256 -key "$stage/server.key" \
    -subj '/CN=postgres' -out "$stage/server.csr"

# Random positive serial; avoid modifying the shared CA serial file.
serial="01$(openssl rand -hex 16)"
openssl x509 -req -sha256 -days "$days" \
    -in "$stage/server.csr" -CA "$ca_cert" -CAkey "$ca_key" \
    -set_serial "0x$serial" -extfile "$stage/extensions.cnf" \
    -extensions postgres_server -out "$stage/server.crt"

chmod 0600 -- "$stage/server.key"
chmod 0644 -- "$stage/server.crt"
openssl pkey -in "$stage/server.key" -check -noout
leaf_cert_pub=$(openssl x509 -in "$stage/server.crt" -noout -pubkey)
leaf_key_pub=$(openssl pkey -in "$stage/server.key" -pubout)
[[ "$leaf_cert_pub" == "$leaf_key_pub" ]] || fail 'Server certificate and key do not match.'
[[ "$leaf_key_pub" != "$ca_key_pub" ]] || fail 'Server key must differ from the CA key.'
openssl x509 -in "$stage/server.crt" -noout -ext basicConstraints | grep -Fq 'CA:FALSE' || fail 'Invalid leaf basic constraints.'
openssl x509 -in "$stage/server.crt" -noout -ext extendedKeyUsage | grep -Fq 'TLS Web Server Authentication' || fail 'Missing serverAuth usage.'
# Check explicit SANs as well as OpenSSL's actual identity verification.
san=$(openssl x509 -in "$stage/server.crt" -noout -ext subjectAltName)
[[ "$san" == *'DNS:postgres, DNS:localhost, IP Address:127.0.0.1'* ]] || fail 'Unexpected server SANs.'
for hostname in postgres localhost; do
    openssl verify -no-CApath -no-CAstore -CAfile "$ca_cert" \
        -purpose sslserver -verify_hostname "$hostname" "$stage/server.crt"
done
openssl verify -no-CApath -no-CAstore -CAfile "$ca_cert" \
    -purpose sslserver -verify_ip 127.0.0.1 "$stage/server.crt"
openssl x509 -in "$stage/server.crt" -noout -checkend "$((days * 86400 - 300))"

rm -- "$stage/server.csr" "$stage/extensions.cnf"
release="$pki_dir/release-$serial"
[[ ! -e "$release" && ! -L "$release" ]] || fail 'Release path already exists.'
# Publish the complete pair with a same-filesystem directory rename.
mv -T -- "$stage" "$release"
stage=''

openssl x509 -in "$release/server.crt" -noout -subject -issuer -dates -fingerprint -sha256
printf '\nTLS candidate: %s\n' "$release"
printf 'Certificate provisioning: PASSED (not activated)\n'
