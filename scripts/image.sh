set -eu

cd "$(dirname "$0")/.."

golang=$(sed -n 's/^FROM \(golang:[^ ]*\) AS go$/\1/p' Dockerfile)
image=magntre-core:image-test
core=magntre-core-image-$$
helper=$core-keys

docker build --quiet --tag "$image" .

trap 'docker stop "$core" >/dev/null 2>&1 || true; docker stop --time 0 "$helper" >/dev/null' EXIT
docker run --rm --detach --name "$helper" --volume /etc/magntre-core --entrypoint sleep "$golang" 120 >/dev/null

docker exec --interactive "$helper" sh -s <<'KEYS'
set -eu
cd /etc/magntre-core
umask 077
for key in ca server callers signing; do
  openssl genpkey -algorithm ML-DSA-87 -provparam ml-dsa.output_formats=seed-only -out $key.key
done
for ca in ca callers; do
  openssl req -x509 -key $ca.key -days 1 -subj /CN=$ca \
    -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign -out $ca.pem
done
printf 'keyUsage=digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:core\n' > server.ext
openssl req -new -key server.key -subj /CN=server -out server.csr
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 1 -extfile server.ext -out server.pem
cat > config.json <<'CONFIG'
{
  "issuer": "core.example",
  "server": {
    "listen": "0.0.0.0:8443",
    "certificate": "/etc/magntre-core/server.pem",
    "key": "/etc/magntre-core/server.key",
    "callerCAs": "/etc/magntre-core/callers.pem",
    "signingKey": "/etc/magntre-core/signing.key"
  },
  "targets": [],
  "callers": []
}
CONFIG
chmod 644 config.json ./*.pem
chmod 755 .
chown -R 65532:65532 .
KEYS

docker run --rm --name "$core" --network "container:$helper" --volumes-from "$helper:ro" "$image" &
serving=$!

handshake() {
  echo | docker exec --interactive "$helper" openssl s_client -connect 127.0.0.1:8443 -tls1_3 \
    -groups MLKEM1024 -alpn h2 -CAfile /etc/magntre-core/ca.pem -verify_return_error -verify_hostname core 2>&1
}

attempts=0
until answer=$(handshake); do
  attempts=$((attempts + 1))
  if [ "$attempts" -eq 10 ]; then
    printf 'no verified handshake with the image:\n%s\n' "$answer" >&2
    exit 1
  fi
  sleep 1
done
if ! printf '%s\n' "$answer" | grep -qF 'Cipher is TLS_AES_256_GCM_SHA384'; then
  printf 'the handshake with the image is not AES-256:\n%s\n' "$answer" >&2
  exit 1
fi

answer=$(docker exec "$core" /magntre-core reload)
digest=$(printf '%s\n' "$answer" | sed -n 's/.* with sha384 \([0-9a-f]\{96\}\):.*/\1/p')
if [ -z "$digest" ]; then
  printf 'reload in the image did not name the file it checked:\n%s\n' "$answer" >&2
  exit 1
fi
attempts=0
until docker logs "$core" 2>&1 | grep -F '"msg":"configuration reloaded"' | grep -qF "\"sha384\":\"$digest\""; do
  attempts=$((attempts + 1))
  if [ "$attempts" -eq 10 ]; then
    echo 'the image did not apply the file that reload checked' >&2
    exit 1
  fi
  sleep 1
done

docker stop "$core" >/dev/null
wait "$serving"
echo "the image serves, reloads and stops cleanly"
