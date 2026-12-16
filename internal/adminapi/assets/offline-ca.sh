#!/usr/bin/env bash
# Run on an offline computer with OpenSSL. Keep the encrypted root key here.
set -euo pipefail
umask 077
usage(){ echo 'Usage: bash offline-ca.sh init ROOT_DIR "Root CA name" OR bash offline-ca.sh sign ROOT_DIR intermediate.csr OUTPUT.crt' >&2; exit 2; }
case "${1:-}" in
 init)
  [[ $# = 3 && -n "$3" && "$3" != *[![:alnum:][:space:]_.-]* ]] || usage
  mkdir -m 700 -- "$2"
  openssl genpkey -algorithm RSA -aes-256-cbc -pkeyopt rsa_keygen_bits:4096 -out "$2/root.key"
  openssl req -new -x509 -sha384 -days 3650 -key "$2/root.key" -subj "/CN=$3" -out "$2/root.crt" \
    -addext 'basicConstraints=critical,CA:TRUE,pathlen:1' -addext 'keyUsage=critical,keyCertSign,cRLSign' -addext 'subjectKeyIdentifier=hash'
  openssl x509 -in "$2/root.crt" -noout -fingerprint -sha256
  ;;
 sign)
  [[ $# = 4 && -r "$2/root.key" && -r "$2/root.crt" && -r "$3" ]] || usage
  openssl req -in "$3" -verify -noout
  openssl req -in "$3" -noout -subject -nameopt RFC2253
  openssl req -in "$3" -outform DER | openssl dgst -sha256
  read -r -p 'Compare the CSR SHA-256 above with Halocta Auth. Type SIGN to continue: ' approval
  [[ "$approval" = SIGN ]] || exit 1
  openssl x509 -in "$2/root.crt" -noout -checkend $((730*86400+60)) || { echo 'Root validity is too short for a two-year intermediate.' >&2; exit 1; }
  tmp=$(mktemp -d); trap 'rm -rf -- "$tmp"' EXIT
  printf '%s\n' 'basicConstraints=critical,CA:TRUE,pathlen:0' 'keyUsage=critical,keyCertSign,cRLSign' 'subjectKeyIdentifier=hash' 'authorityKeyIdentifier=keyid,issuer' >"$tmp/extensions"
  openssl x509 -req -sha384 -days 730 -in "$3" -CA "$2/root.crt" -CAkey "$2/root.key" \
    -set_serial "0x$(openssl rand -hex 16)" -extfile "$tmp/extensions" -out "$tmp/signed.crt"
  openssl verify -CAfile "$2/root.crt" "$tmp/signed.crt"
  (set -C; cat "$tmp/signed.crt" > "$4")
  ;;
 *) usage ;;
esac
