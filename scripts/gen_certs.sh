#!/usr/bin/env bash
# Generate a throwaway test PKI for the EAP-TLS scenarios.
# Output goes to a gitignored directory (default: run/pki).  Re-run freely;
# every invocation produces fresh keys.  Nothing here is ever committed.
#
#   lab CA ──┬── server        (RADIUS server cert, serverAuth)
#            ├── client-good   (valid client cert)
#            ├── client-expired(validity window entirely in the past)
#            └── client-revoked(valid dates, listed in the CA's CRL)
#   rogue CA ─── client-rogue  (chains to a CA the server does not trust)
set -euo pipefail

OUT="${1:-$(cd "$(dirname "$0")/.." && pwd)/run/pki}"
rm -rf "$OUT"
mkdir -p "$OUT"
cd "$OUT"
umask 077

CURVE=prime256v1

mk_ca() {  # name cn
    local n=$1 cn=$2
    mkdir -p "$n/db"
    : > "$n/db/index.txt"
    echo 1000 > "$n/db/serial"
    echo 1000 > "$n/db/crlnumber"
    cat > "$n/ca.cnf" <<CNF
[ ca ]
default_ca = lab
[ lab ]
dir            = $OUT/$n
database       = \$dir/db/index.txt
serial         = \$dir/db/serial
crlnumber      = \$dir/db/crlnumber
new_certs_dir  = \$dir/db
certificate    = \$dir/ca.pem
private_key    = \$dir/ca.key
default_md     = sha256
default_days   = 30
default_crl_days = 30
policy         = any
unique_subject = no
copy_extensions = none
[ any ]
commonName     = supplied
[ server_ext ]
basicConstraints = critical,CA:false
keyUsage         = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName   = DNS:radius.lab.test
[ client_ext ]
basicConstraints = critical,CA:false
keyUsage         = critical,digitalSignature
extendedKeyUsage = clientAuth
CNF
    openssl ecparam -name $CURVE -genkey -noout -out "$n/ca.key"
    openssl req -x509 -new -key "$n/ca.key" -sha256 -days 30 \
        -subj "/CN=$cn" -out "$n/ca.pem" \
        -addext "basicConstraints=critical,CA:true" \
        -addext "keyUsage=critical,keyCertSign,cRLSign"
}

issue() {  # ca name cn ext [startdate enddate]
    local ca=$1 name=$2 cn=$3 ext=$4
    openssl ecparam -name $CURVE -genkey -noout -out "$name.key"
    openssl req -new -key "$name.key" -subj "/CN=$cn" -out "$name.csr"
    local dates=(-days 30)
    if [ $# -ge 6 ]; then dates=(-startdate "$5" -enddate "$6"); fi
    openssl ca -batch -config "$ca/ca.cnf" -extensions "$ext" "${dates[@]}" \
        -in "$name.csr" -out "$name.pem" -notext 2>/dev/null
    rm -f "$name.csr"
}

mk_ca labca "Lab Test Root CA"
mk_ca rogueca "Rogue Test CA"

issue labca server         radius.lab.test     server_ext
issue labca client-good    sta-good@lab.test    client_ext
issue labca client-revoked sta-revoked@lab.test client_ext
# validity window: 2020-01-01 .. 2020-02-01 (long expired)
issue labca client-expired sta-expired@lab.test client_ext 20200101000000Z 20200201000000Z
issue rogueca client-rogue sta-rogue@lab.test   client_ext

openssl ca -batch -config labca/ca.cnf -revoke client-revoked.pem -crl_reason keyCompromise 2>/dev/null
openssl ca -batch -config labca/ca.cnf -gencrl -out labca/crl.pem 2>/dev/null

# hashed CA directory for FreeRADIUS (ca_path + check_crl)
mkdir -p cadir
cp labca/ca.pem cadir/labca.pem
cp labca/crl.pem cadir/labca-crl.pem
openssl rehash cadir >/dev/null 2>&1 || c_rehash cadir >/dev/null

# hostapd / wpa_supplicant run as root; freeradius as the invoking user
chmod -R go-rwx "$OUT"

echo "PKI written to $OUT"
for c in server client-good client-revoked client-expired client-rogue; do
    printf '  %-15s %s  %s\n' "$c" \
        "$(openssl x509 -in $c.pem -noout -issuer | sed 's/issuer=//')" \
        "$(openssl x509 -in $c.pem -noout -enddate)"
done
