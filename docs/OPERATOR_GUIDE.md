# Operator Guide: `tz-eth-signer`

> [!WARNING]
> **DEPRECATED (Phase-0 BLS-Only — Scheduled for Replacement)**: This operator guide targets the superseded Phase-0 BLS-only codebase (`legacy/v1-bls/`). Do not extend this guide for V4; it will be replaced during V4 cutover per **[`docs/ARCHITECTURE_V4.md`](ARCHITECTURE_V4.md)** and **[`docs/AI_DEV_PLAN_V4.md`](AI_DEV_PLAN_V4.md)**.

Deployment and Day-0 through Day-3 runbooks for `tz-eth-signer`.

Topology: the embedded Arm TrustZone board (2-4 GB RAM, 8-32 GB eMMC) runs `tz-signer-ta` (OP-TEE Secure World) and `tz-signer-http` (Normal World, native `rustls` mTLS). Your Execution Layer, Beacon Node, and Consensus Layer validator clients run on a separate x86_64 host over a dedicated private Ethernet or USB-Ethernet link.

## Day 0: mTLS PKI, `systemd`, and CL Validator Clients

### 0.1 Generate Dedicated mTLS PKI

`tz-signer-http` refuses non-loopback binds without mutual TLS (`--tls-cert`, `--tls-key`, `--tls-client-ca`). Generate a dedicated ECDSA P-256 CA, server cert, client cert, and PKCS#12/truststore bundles on an offline machine:

```bash
export SIGNER_IP="10.99.0.2"           # Private NIC IP on the Arm signer board
export P12_PASS="change-this-strong-password"
umask 077
mkdir -p pki && cd pki

# 1. Private CA (5 years)
openssl ecparam -name prime256v1 -genkey -noout -out ca.key
openssl req -x509 -new -key ca.key -subj "/CN=tz-signer-private-ca" -days 1825 -sha256 \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -out ca.crt

# 2. Signer server cert (SAN must match private NIC IP / DNS)
cat > srv.ext <<EOF
basicConstraints=CA:FALSE
keyUsage=digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=IP:${SIGNER_IP},IP:127.0.0.1,DNS:localhost
EOF
openssl ecparam -name prime256v1 -genkey -noout -out server.key
openssl req -new -key server.key -subj "/CN=tz-signer" -out server.csr
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -out server.crt -days 825 -sha256 -extfile srv.ext

# 3. Validator host client cert
cat > cli.ext <<EOF
basicConstraints=CA:FALSE
keyUsage=digitalSignature
extendedKeyUsage=clientAuth
EOF
openssl ecparam -name prime256v1 -genkey -noout -out client.key
openssl req -new -key client.key -subj "/CN=eth2-validator-host" -out client.csr
openssl x509 -req -in client.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -out client.crt -days 825 -sha256 -extfile cli.ext

# 4. PKCS#12 identity (Lighthouse native mTLS & Teku keystore)
openssl pkcs12 -export -inkey client.key -in client.crt -certfile ca.crt \
  -out client.p12 -passout "pass:${P12_PASS}"

# 5. PKCS#12 truststore (Teku only; requires keytool from OpenJDK)
keytool -importcert -noprompt -alias tz-signer-ca -file ca.crt \
  -keystore truststore.p12 -storetype PKCS12 -storepass "${P12_PASS}"

rm -f server.csr client.csr srv.ext cli.ext ca.srl
```

Distribution: copy `ca.crt`, `server.crt`, `server.key` (`0600`) to `/etc/tz-signer/tls/` on the Arm board; copy `ca.crt`, `client.crt`, `client.key` (`0600`), `client.p12` (`0600`) (plus `truststore.p12` for Teku) to `/etc/eth2-signer-tls/` on the x86_64 host; keep `ca.key` offline.

### 0.2 Hardened `systemd` Unit (Arm Board)

Install the AArch64 `tz-signer-http` and `tz-admin-cli` binaries in `/usr/local/bin/`, create a `tzsigner` user in group `teeclnt` (owning `/dev/tee0`), and write `/etc/systemd/system/tz-signer-http.service`:

```ini
[Unit]
Description=Arm TrustZone OP-TEE Ethereum Validator Signer HTTP Daemon
After=network-online.target tee-supplicant.service
Wants=network-online.target
Requires=tee-supplicant.service

[Service]
Type=simple
User=tzsigner
Group=teeclnt
# Keep --enable-admin-http OFF in production (admin ops run locally via `tz-admin-cli --tee`).
# --enable-metrics exposes read-only GET /metrics and GET /api/v1/tz/stats over mTLS.
ExecStart=/usr/local/bin/tz-signer-http \
  --listen 10.99.0.2:9000 \
  --tls-cert /etc/tz-signer/tls/server.crt \
  --tls-key /etc/tz-signer/tls/server.key \
  --tls-client-ca /etc/tz-signer/tls/ca.crt \
  --max-batch-size 64 \
  --max-queue-depth 1024 \
  --sign-timeout-secs 300 \
  --enable-metrics
Restart=on-failure
RestartSec=2s
# Matches tz-signer-http's 10s graceful drain window so in-flight RPMB commits complete cleanly.
TimeoutStopSec=15s
KillSignal=SIGTERM

NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ReadOnlyPaths=/etc/tz-signer/tls
DevicePolicy=closed
DeviceAllow=/dev/tee0 rw
RestrictAddressFamilies=AF_INET AF_INET6
LimitNOFILE=4096

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now tz-signer-http.service
sudo journalctl -u tz-signer-http.service -n 20 --no-pager
```

Note: `tz-signer-http` requires `--features optee` to compile (no mock transport exists in production builds); run `tz-signer-http --help` on the Arm target for all flags.

### 0.3 Consensus Layer Validator Client Configs

#### Lighthouse (Direct PKCS#12 mTLS)

```yaml
# /var/lib/lighthouse/validators/validator_definitions.yml
---
- enabled: true
  voting_public_key: "0x<96_HEX_VALIDATOR_PUBKEY>"
  type: web3signer
  url: "https://10.99.0.2:9000"
  root_certificate_path: "/etc/eth2-signer-tls/ca.crt"
  client_identity_path: "/etc/eth2-signer-tls/client.p12"
  client_identity_password: "<P12_PASS>"
  request_timeout_ms: 15000
```

#### Teku (Direct PKCS#12 mTLS)

```bash
teku validator-client \
  --beacon-node-api-endpoint=http://127.0.0.1:5052 \
  --validators-external-signer-url=https://10.99.0.2:9000 \
  --validators-external-signer-public-keys=external-signer \
  --validators-external-signer-keystore=/etc/eth2-signer-tls/client.p12 \
  --validators-external-signer-keystore-password-file=/etc/eth2-signer-tls/p12.pass \
  --validators-external-signer-truststore=/etc/eth2-signer-tls/truststore.p12 \
  --validators-external-signer-truststore-password-file=/etc/eth2-signer-tls/p12.pass \
  --validators-proposer-default-fee-recipient=0x<ALLOWLISTED_FEE_RECIPIENT>
```

#### Loopback `nginx` mTLS Sidecar (for Prysm, Nimbus, and Lodestar)

Stock Prysm VC and Nimbus VC lack native client-cert flags on their external-signer clients. Run a loopback-only `nginx` sidecar on the x86_64 validator host for pooled HTTP/1.1 keep-alive mTLS to `10.99.0.2:9000`:

```nginx
# /etc/nginx/conf.d/tz-signer-mtls-sidecar.conf (x86_64 validator host only)
upstream tz_signer_arm {
    server 10.99.0.2:9000;
    keepalive 16;
    keepalive_timeout 55s;
}

server {
    listen 127.0.0.1:9001;
    access_log off;

    location / {
        proxy_pass https://tz_signer_arm;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_set_header Host $http_host;

        proxy_ssl_certificate         /etc/eth2-signer-tls/client.crt;
        proxy_ssl_certificate_key     /etc/eth2-signer-tls/client.key;
        proxy_ssl_trusted_certificate /etc/eth2-signer-tls/ca.crt;
        proxy_ssl_verify              on;
        proxy_ssl_verify_depth        2;
        proxy_ssl_server_name         on;
        proxy_ssl_protocols           TLSv1.2 TLSv1.3;

        proxy_connect_timeout 5s;
        proxy_read_timeout    60s;
        proxy_send_timeout    30s;
    }
}
```

#### Prysm (via `127.0.0.1:9001`)

```bash
validator \
  --beacon-rpc-provider=127.0.0.1:4000 \
  --validators-external-signer-url=http://127.0.0.1:9001 \
  --validators-external-signer-public-keys=http://127.0.0.1:9001/api/v1/eth2/publicKeys \
  --suggested-fee-recipient=0x<ALLOWLISTED_FEE_RECIPIENT> \
  --suggested-gas-limit=36000000
```

#### Nimbus (via `127.0.0.1:9001`)

Place `remote_keystore.json` in each validator directory:

```json
{
  "version": 1,
  "pubkey": "0x<96_HEX_VALIDATOR_PUBKEY>",
  "remote": "http://127.0.0.1:9001",
  "type": "web3signer"
}
```

```bash
nimbus_validator_client \
  --beacon-node=http://127.0.0.1:5052 \
  --data-dir=/var/lib/nimbus_vc \
  --validators-dir=/var/lib/nimbus_vc/validators \
  --suggested-fee-recipient=0x<ALLOWLISTED_FEE_RECIPIENT> \
  --suggested-gas-limit=36000000
```

#### Lodestar (via `127.0.0.1:9001`)

```bash
lodestar validator \
  --beaconNodes=http://127.0.0.1:5052 \
  --externalSigner.url=http://127.0.0.1:9001 \
  --externalSigner.fetch \
  --suggestedFeeRecipient=0x<ALLOWLISTED_FEE_RECIPIENT> \
  --defaultGasLimit=36000000
```

## Day 1: Provisioning & Air-Gapped 2-of-3 Ceremony

`tz-admin-cli` rejects raw secret keys or passwords on CLI `argv`. Pass secrets only via `file:<PATH>`, `@<PATH>`, `env:<VAR>`, or `-` / `stdin`.

### 1.1 Network Genesis & EIP-7044 Constants

Always pin `--capella-fork-version` at `init` so EIP-7044 `VOLUNTARY_EXIT` and `sign-presigned-exit` enforce the exact Capella fork domain:

| Network | `--gvr` (`genesis_validators_root`) | `--gfv` (`genesis_fork_version`) | `--capella-fork-version` |
| :--- | :--- | :--- | :--- |
| Mainnet | `0x4b363db94e286120d76eb905340fdd4e54bfe9f06bf33ff6cf5ad27f511bfe95` | `0x00000000` | `0x03000000` |
| Hoodi | `0x212f13fc4df078b6cb7db228f1c8307566dcecf900867401a92023d7ba99cb5f` | `0x10000910` | `0x40000910` |

### 1.2 Generate 2-of-3 Ed25519 Admin Keys Offline

Run on three separate air-gapped machines (writes `0600` hex seed atomically, never prints the seed, refuses overwrite without `--force`):

```bash
# Repeat on Co-Signers 0, 1, 2 for admin0.seed, admin1.seed, admin2.seed
tz-admin-cli admin-keygen --out ./admin0.seed
# STDOUT: { "pubkey": "0x<ADMIN0_PK>", "seed_file": "./admin0.seed" }
```

### 1.3 Initialize TA Over Local `/dev/tee0` & Verify UART1

Attach a serial cable to the board's Secure World console (`UART1`) and run `init` locally over `/dev/tee0`:

```bash
export GVR="0x4b363db94e286120d76eb905340fdd4e54bfe9f06bf33ff6cf5ad27f511bfe95"
export GFV="0x00000000"
export CAPELLA_FV="0x03000000"
export FEE_REC="0x<YOUR_FEE_RECIPIENT>"

tz-admin-cli init \
  --gvr "${GVR}" \
  --gfv "${GFV}" \
  --threshold 2 \
  --admin-pubkey "0x<ADMIN0_PK>" \
  --admin-pubkey "0x<ADMIN1_PK>" \
  --admin-pubkey "0x<ADMIN2_PK>" \
  --fee-recipient "${FEE_REC}" \
  --max-gas-limit 60000000 \
  --capella-fork-version "${CAPELLA_FV}" \
  --tee
```

Before importing any validator keys, compare `import_pubkey` and `admin_set_hash` in the CLI output character-for-character against the S-EL0 UART1 line:

```text
[tz-signer-ta] CMD_INIT OK gvr=0x4b363db9... import_pubkey=0x<TA_IMPORT_PK> admin_threshold=2/3 admin_set_hash=0x<ADMIN_SET_HASH>
```

Stop immediately if either value differs.

### 1.4 Provision Validator Keys (2-of-3)

Each `CMD_ADMIN` call requires `nonce = admin_nonce + 1` (check via `tz-admin-cli status --tee`).

#### Option A: Generate Non-Exportable Key Inside Secure World (Model A)

```bash
tz-admin-cli keygen --gvr "${GVR}" --nonce 1 --unsigned-out keygen_n1.json
# On Air-Gapped Co-Signers 0 and 1: inspect decoded action FIRST, then sign
tz-admin-cli inspect-bundle --bundle keygen_n1.json
tz-admin-cli sign-bundle --bundle keygen_n1.json --signer-index 0 --admin-seed file:./admin0.seed --out keygen_n1_sig0.json
# Repeat on Co-Signer 1 -> keygen_n1_sig1.json, then dispatch on Arm board over /dev/tee0:
tz-admin-cli combine-sigs --bundle keygen_n1.json --sig keygen_n1_sig0.json --sig keygen_n1_sig1.json --tee
# STDOUT: { "action": "KeyGenerated", "pubkey": "0x<VAL_PUBKEY>" }
```

#### Option B: Import Existing EIP-2335 Keystore End-to-End Encrypted (Model B)

When migrating an active validator, run `import-slashing` **before** importing its key.

```bash
# Offline workstation holding EIP-2335 keystore (inspect + co-sign on 2 hosts, then combine-sigs --tee):
tz-admin-cli import-eip2335 --gvr "${GVR}" --nonce 1 --ta-import-pubkey "0x<TA_IMPORT_PK>" \
  --keystore ./keystore-m_12381_3600_0_0_0.json --password file:./keystore_password.txt \
  --unsigned-out import_n1.json
```

### 1.5 Pre-Sign an EIP-7044 Voluntary Exit (Model A DR)

With `allow_voluntary_exit = false` (HTTP `VOLUNTARY_EXIT` stays `403`), M-of-N quorum signs a Beacon API / Lido `validator-ejector` exit inside S-EL0 (fork flags optional because TA pins `capella_fork_version`):

```bash
tz-admin-cli sign-presigned-exit --gvr "${GVR}" --nonce 2 --pubkey "0x<VAL_PUBKEY>" \
  --epoch 350000 --validator-index 123456 --unsigned-out exit_n2.json
# Inspect + co-sign on 2 air-gapped hosts, then dispatch.
# Redirect stdout to /dev/null so bearer exit JSON is not echoed into shell/CI logs!
tz-admin-cli combine-sigs --bundle exit_n2.json --sig exit_n2_sig0.json --sig exit_n2_sig1.json \
  --json-out ./presigned_exit_123456.json --tee >/dev/null
```

The `0600` file contains strictly `{"message":{"epoch":"...","validator_index":"..."},"signature":"0x..."}`. Confirm `SignPreSignedExit OK` on UART1 and store encrypted offline.

Warning: `update-policy` replaces the entire `PolicyConfig` atomically; always re-pass `--fee-recipient`, `--max-gas-limit`, and `--capella-fork-version` (`stderr` warns if allowlist or Capella fork version is left empty).

## Day 2: Monitoring, Alerts & Incident Triage

### 2.1 Health Probes & Prometheus Metrics

```bash
MTLS="--cacert /etc/eth2-signer-tls/ca.crt --cert /etc/eth2-signer-tls/client.crt --key /etc/eth2-signer-tls/client.key"

# Liveness (probes Group Commit dispatcher + OP-TEE TA CMD_GET_STATUS -> "OK")
curl ${MTLS} https://10.99.0.2:9000/upcheck

# Read-only Prometheus metrics & JSON stats (requires --enable-metrics; /api/v1/tz/{init,admin,status} stay 404)
curl ${MTLS} https://10.99.0.2:9000/metrics
curl ${MTLS} https://10.99.0.2:9000/api/v1/tz/stats
```

Recommended Prometheus alerts:

| Condition | Severity | Action |
| :--- | :---: | :--- |
| `/upcheck != 200` for `30s` | CRITICAL | Signer, `tee-supplicant`, or OP-TEE TA unreachable; check `journalctl -u tz-signer-http -u tee-supplicant`. |
| `increase(tz_signer_sign_slashing_rejected_total[5m]) > 0` | CRITICAL | EIP-3076 blocked a slashable request (`412`). Do not restart or override; check CL logs for duplicate keys or desync. |
| `increase(tz_signer_sign_policy_rejected_total[5m]) > 0` | HIGH | TA policy blocked a request (`403`); inspect exact reason in `journalctl -u tz-signer-http`. |
| `increase(tz_signer_tls_handshake_errors_total[5m]) > 0` | HIGH | Untrusted/expired client cert or LAN probe; check peer IP and error in `journalctl`. |
| `increase(tz_signer_queue_full_rejects_total[5m]) > 0` or `increase(tz_signer_ta_error_batches_total[5m]) > 0` | HIGH | Queue full (`503`) or TEE/RPMB error (`500`); check RPMB space and `tee-supplicant`. |

### 2.2 HTTP Error & Log Triage

`tz-signer-http` logs secret-free `WARN` lines on `stderr` (`[tz-signer-http] WARN sign rejected status=... type=... pubkey=0x... reason="..."`) and returns exact reasons in the HTTP JSON body:

| Status | Error Message in JSON / Logs | Likely Cause & Fix |
| :---: | :--- | :--- |
| `403` | `rejected by TA locked policy: fee_recipient not in allowlist` | CL `--suggested-fee-recipient` disagrees with TA policy. Fix CL flag or run M-of-N `update-policy`. |
| `403` | `rejected by TA locked policy: gas_limit is zero or exceeds max_gas_limit` | CL builder gas limit exceeds `max_gas_limit` (default `60,000,000`). Lower CL flag or update policy. |
| `403` | `rejected by TA locked policy: HTTP VOLUNTARY_EXIT signing is disabled (use offline admin sign-presigned-exit)` | Expected defense. Keep HTTP exits locked; use `tz-admin-cli sign-presigned-exit --tee`. |
| `403` | `rejected by TA locked policy: DEPOSIT signing is disabled` / `DEPOSIT genesis_fork_version mismatch` / `payload pubkey does not match signing validator key` | Expected defense. Only enable `DEPOSIT` temporarily in isolated staging. |
| `403` | `genesis_validators_root mismatch` | CL client is connected to the wrong network (e.g. Hoodi vs Mainnet). |
| `412` | `slashing protection refused to sign: block slot <= highest signed slot (double proposal protection)` | Duplicate/lower-slot proposal. Check for duplicate CL processes or beacon reorgs. |
| `412` | `slashing protection refused to sign: attestation target_epoch <= highest signed target_epoch (double/surrounded vote protection)` / `attestation source_epoch < highest signed source_epoch (surround vote protection)` / `invalid attestation source/target epoch order` | Double or surround vote blocked by EIP-3076. Check for duplicate CLs, stale BN head, or a `504` retry after a completed RPMB commit. |
| `404` | `public key not found or disabled` | Key was disabled (tombstoned) or never imported; check `tz-admin-cli pubkeys --tee`. |
| `404` | `not found` on `/api/v1/tz/*` | Expected in production (`--enable-admin-http` OFF). Use local `tz-admin-cli ... --tee`. |
| `400` | `signingRoot does not match TA-computed signing root` | CL `signingRoot` disagreed with TA's SSZ root. Check `--preset` (`mainnet` vs `minimal`) and CL version. |
| `504` | `signing request timed out` | Batch exceeded `--sign-timeout-secs`. If the TA still committed RPMB, a CL retry safely receives `412`. |
| TLS | `[tz-signer-http] WARN tls handshake failed peer=... error="..."` | Expired/untrusted client cert, missing PKCS#12, or plaintext HTTP hitting HTTPS. Verify against `/etc/tz-signer/tls/ca.crt`. |

## Day 3: Migration, Key Rotation & Disaster Recovery

### 3.1 Live Migration to Web3Signer (or Board B)

1. Stop CL clients for the migrating pubkey(s).
2. Disable keys on Board A via 2-of-3 `disable-key --tee` (permanent RPMB tombstone):
   ```bash
   tz-admin-cli disable-key --gvr "${GVR}" --nonce "${NONCE}" --pubkey "0x<VAL_PUBKEY>" --unsigned-out disable.json
   # Inspect + co-sign on 2 air-gapped hosts, then:
   tz-admin-cli combine-sigs --bundle disable.json --sig s0.json --sig s1.json --tee
   ```
3. Export EIP-3076 v5 JSON via 2-of-3 `export-slashing --tee`:
   ```bash
   tz-admin-cli export-slashing --gvr "${GVR}" --nonce "$((NONCE + 1))" --unsigned-out export.json
   # Inspect + co-sign on 2 air-gapped hosts, then:
   tz-admin-cli combine-sigs --bundle export.json --sig e0.json --sig e1.json --json-out ./slashing_export.json --tee >/dev/null
   ```
4. Wait `>= 2` finalized epochs (~13 min).
5. Import `slashing_export.json` **before** importing keys:
   - Web3Signer: `web3signer eth2 slashing-protection import --data-file=./slashing_export.json`
   - Board B (`tz-eth-signer`): 2-of-3 `tz-admin-cli import-slashing --interchange ./slashing_export.json ... --tee` first, then `import-eip2335`.
6. Dry-run verify `HTTP 412` on a historical slot/epoch before reconnecting CLs.

### 3.2 Rotate a Lost or Compromised Admin Key (2-of-3)

If Co-Signer 2 loses their seed while Co-Signers 0 and 1 remain intact:

1. Generate a replacement keypair on the new air-gapped Co-Signer 2 machine (`tz-admin-cli admin-keygen --out ./admin2_new.seed`).
2. Check `admin_nonce` (`tz-admin-cli status --tee`) and build `rotate-admin-set` (`--threshold` required):
   ```bash
   tz-admin-cli rotate-admin-set --gvr "${GVR}" --nonce "$((CURRENT_NONCE + 1))" --threshold 2 \
     --admin-pubkey "0x<ADMIN0_PK>" --admin-pubkey "0x<ADMIN1_PK>" --admin-pubkey "0x<ADMIN2_NEW_PK>" \
     --unsigned-out rotate_admin.json
   ```
3. Co-Signers 0 and 1 run `inspect-bundle` (checking `threshold=2/3`, all pubkeys, and `admin_set_hash`), then `sign-bundle`.
4. Dispatch via `tz-admin-cli combine-sigs --bundle rotate_admin.json --sig r0.json --sig r1.json --tee` and verify on UART1 (`[tz-signer-ta] RotateAdminSet OK admin_threshold=2/3 admin_set_hash=0x...`). The lost key is immediately revoked in RPMB.

### 3.3 Pre-Signed Exit Broadcast & Dead-Board Disaster Recovery

**Model A (TA-Generated Keys)**: confirm `current_epoch >= message.epoch`, then broadcast the Day-1 exit (or trigger an EIP-7002 exit where withdrawal credentials allow):

```bash
curl -i -X POST "http://127.0.0.1:5052/eth/v1/beacon/pool/voluntary_exits" \
  -H "Content-Type: application/json" --data-binary @./presigned_exit_123456.json
# Expected: HTTP/1.1 200 OK
```

Lido Curated / CSM operators can encrypt and load `presigned_exit_123456.json` directly into Lido `validator-ejector`.

**Model B (Offline Cold Backup)**: (1) Physically destroy dead Board A's eMMC chip; (2) Wait `>= 2` finalized epochs past the last on-chain duty; (3) Build a conservative EIP-3076 v5 floor (`slot = head_slot + 64`, `source_epoch = current_epoch + 2`, `target_epoch = current_epoch + 3`); (4) Provision spare Board B (`init --tee` + UART1 check), run `import-slashing --tee` FIRST, then `import-eip2335 --tee`; (5) Dry-run verify `HTTP 412` before reconnecting CLs.

See [`THREAT-MODEL.md`](./THREAT-MODEL.md) for the trust boundary, RPMB capacity table, and hardware production hardening checklist.
