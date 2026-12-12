# VAR — Verifiable Agent Runtime
# ──────────────────────────────────────────────────────────────────────────────
# Targets
#   build              zig build (produces zig-out/bin/VAR and zig-out/bin/VAR-gateway)
#   build-eif          build Docker image and package into an Enclave Image File
#   create-ecr         create the ECR repository (idempotent; run once before push-ecr)
#   push-ecr           push the Docker image to ECR (requires AWS credentials)
#   run                start the enclave (requires nitro-cli and an EIF)
#   stop               terminate the running enclave
#   logs               stream the enclave console
#   pcr0               print the PCR0 measurement of the EIF (use after build-eif)
#   gen-token-signing-key  generate the offline Ed25519 signing keypair (run once; see provision-api-token)
#   provision-api-token  seal VAR_API_TOKEN for fetch-at-boot delivery (run once, or on rotation)
#   install-proxy      install the KMS proxy on the host instance (sudo required)
#   install-gateway-proxy  install the production gateway proxy on the host instance (sudo required)
#   install-cloudflared  install the Cloudflare Tunnel exposing the gateway over TLS (sudo required)
#   install-health-check  install the health-check timer on the host instance (sudo required)
#   create-alarm       create the CloudWatch alarm for enclave health (run once)
#   test               run Zig unit tests + Python pytest suites
#   clean              remove build artefacts and the EIF

# ──────────────────────────────────────────────────────────────────────────────
# Configurable variables (override on the command line or in the environment)
# ──────────────────────────────────────────────────────────────────────────────
AWS_ACCOUNT_ID    ?= $(shell aws sts get-caller-identity --query Account --output text 2>/dev/null)
AWS_DEFAULT_REGION ?= us-east-1
ECR_REPO          ?= $(AWS_ACCOUNT_ID).dkr.ecr.$(AWS_DEFAULT_REGION).amazonaws.com/var-enclave
IMAGE_TAG         ?= latest

# nitro-cli enclave configuration
ENCLAVE_CID    ?= 16
ENCLAVE_MEMORY ?= 512
ENCLAVE_CPUS   ?= 2
EIF_PATH       ?= var.eif

# KMS key the enclave uses for sealed resume-state and the sealed API token
# (must match the ENV VAR_KMS_KEY_ARN baked into Dockerfile.nitro).
VAR_KMS_KEY_ARN ?= arn:aws:kms:us-east-1:606670635504:key/308f77f2-2556-4f66-a7d5-39c6c40508d2

# Path to the offline Ed25519 signing key from `make gen-token-signing-key`.
# No default — this file must exist only on a machine you trust, never on
# the host. Required by `make provision-api-token`.
VAR_TOKEN_SIGNING_KEY_FILE ?=

# Cloudflare Tunnel run token. Same sourcing pattern as VAR_API_TOKEN above:
# read from SSM at install time, never written to a file you have to manage.
CLOUDFLARE_TUNNEL_TOKEN ?= $(shell aws ssm get-parameter --name /var/gateway/cloudflare-tunnel-token --with-decryption --region $(AWS_DEFAULT_REGION) --query Parameter.Value --output text 2>/dev/null)
CLOUDFLARED_ARCH ?= $(shell uname -m | sed -e 's/x86_64/amd64/' -e 's/aarch64/arm64/')

# Pinned cloudflared release + its known-good SHA-256 (no official checksums
# file is published for this release, so these were computed by downloading
# and hashing both binaries at pin time: 2026-12-11). Bump CLOUDFLARED_VERSION
# deliberately and recompute both hashes when upgrading -- never point this
# at "latest", since an unpinned, unverified binary download onto a host that
# also runs the Nitro enclave and KMS proxy is exactly the kind of supply
# chain risk this project's own threat model is built to avoid.
CLOUDFLARED_VERSION ?= 2026.12.0
CLOUDFLARED_SHA256_amd64 ?= 55a73f40dfac9bee4a3bde83d8e8ff9364ba35816c4921adca949dc4fb9ba3ef
CLOUDFLARED_SHA256_arm64 ?= 113022beb797eb4bb1fa4a32f451aac7ea013dbfad1a55ee22b59c424bf2d373

# ──────────────────────────────────────────────────────────────────────────────
.PHONY: all build build-eif create-ecr push-ecr run run-debug stop logs pcr0 run-bridge bench-enclave gen-token-signing-key provision-api-token install-proxy install-gateway-proxy install-cloudflared install-health-check create-alarm test clean

all: build

# 1. Build Zig binaries
#    with-ghostty defaults to true (the real Ghostty VT state machine) — do
#    NOT disable it for the enclave build. With it disabled, vt.zig's mock
#    path makes digestState() return a constant [0xDD]*32 for every
#    execution: evidence bundles still look structurally valid but carry no
#    real L2 terminal state, defeating attestation's whole point. If the
#    dependency fetch is flaky on a given network, retry it explicitly
#    (`zig build --fetch`, a few times) rather than falling back to
#    -Dwith-ghostty=false.
build:
	zig build -Doptimize=ReleaseSafe

# 2. Build EIF (build Zig binaries natively, then package into minimal Docker image)
#    VAR_API_TOKEN is no longer baked in here — see `make provision-api-token`:
#    the enclave fetches and decrypts it from the KMS proxy at boot instead,
#    so rotating the token never requires rebuilding the EIF.
build-eif:
	for i in 1 2 3 4 5; do \
	  zig build --fetch && break; \
	  [ "$$i" -eq 5 ] && exit 1; \
	  echo "dependency fetch attempt $$i/5 failed -- retrying in 20s"; \
	  sleep 20; \
	done
	zig build -Doptimize=ReleaseSafe
	docker build -f Dockerfile.nitro -t var-enclave:$(IMAGE_TAG) .
	nitro-cli build-enclave \
	  --docker-uri   var-enclave:$(IMAGE_TAG) \
	  --output-file  $(EIF_PATH)
	@echo ""
	@echo "EIF written to $(EIF_PATH).  PCR0:"
	@$(MAKE) --no-print-directory pcr0

# 3a. Create the ECR repository (idempotent — safe to run if it already exists)
create-ecr:
	aws ecr create-repository \
	  --repository-name var-enclave \
	  --region $(AWS_DEFAULT_REGION) \
	  --image-scanning-configuration scanOnPush=true \
	  --encryption-configuration encryptionType=AES256 \
	  2>&1 | grep -v "RepositoryAlreadyExistsException" || true
	@echo "ECR repository ready: $(ECR_REPO)"

# 3b. Push Docker image to ECR (run create-ecr first if the repo does not exist)
push-ecr:
	aws ecr get-login-password --region $(AWS_DEFAULT_REGION) \
	  | docker login --username AWS --password-stdin $(ECR_REPO)
	docker tag  var-enclave:$(IMAGE_TAG) $(ECR_REPO):$(IMAGE_TAG)
	docker push $(ECR_REPO):$(IMAGE_TAG)

# 4. Launch the enclave
run:
	nitro-cli run-enclave \
	  --enclave-cid  $(ENCLAVE_CID) \
	  --memory       $(ENCLAVE_MEMORY) \
	  --cpu-count    $(ENCLAVE_CPUS) \
	  --eif-path     $(EIF_PATH)

# 4b. Launch with debug console (development only — disables attestation)
run-debug:
	nitro-cli run-enclave \
	  --enclave-cid  $(ENCLAVE_CID) \
	  --memory       $(ENCLAVE_MEMORY) \
	  --cpu-count    $(ENCLAVE_CPUS) \
	  --eif-path     $(EIF_PATH) \
	  --debug-mode \
	  --attach-console

# 5. Terminate the running enclave (first one returned by describe-enclaves)
stop:
	nitro-cli terminate-enclave \
	  --enclave-id $$(nitro-cli describe-enclaves | jq -r '.[0].EnclaveID')

# 6. Stream the enclave console (Ctrl-C to detach)
logs:
	nitro-cli console \
	  --enclave-id $$(nitro-cli describe-enclaves | jq -r '.[0].EnclaveID')

# 7. Print the PCR0 measurement (use this value in the KMS key policy)
pcr0:
	@nitro-cli describe-eif --eif-path $(EIF_PATH) | jq -r '.Measurements.PCR0'

# 8a. Run the vsock bridge — DEV/OPERATOR ONLY (see vsock_bridge.py header)
run-bridge:
	VAR_BRIDGE_DEV=1 python3 src/host/vsock_bridge.py \
	  --tcp-port  8765 \
	  --vsock-cid $(ENCLAVE_CID) \
	  --vsock-port 8765

# 8b. Run the Argon2id benchmark inside the enclave via vsock bridge (bridge must be running)
bench-enclave:
	curl -s http://127.0.0.1:8765/benchmark | python3 -m json.tool

# 8c. Generate the offline Ed25519 signing keypair (run ONCE, directly in your
#     own terminal — never through an agent or CI, since the private key must
#     never appear in a transcript or log). Prints the public key hex to bake
#     into Dockerfile.nitro's VAR_API_TOKEN_SIGN_PUBKEY before the next build-eif.
gen-token-signing-key:
	@test -n "$(VAR_TOKEN_SIGNING_KEY_FILE)" || { echo "set VAR_TOKEN_SIGNING_KEY_FILE to where the private key should be written" >&2; exit 1; }
	python3 tools/seal_api_token.py --genkey $(VAR_TOKEN_SIGNING_KEY_FILE)

# 8d. Seal VAR_API_TOKEN for fetch-at-boot delivery (run once, or on rotation).
#     Reads the plaintext token from /var/gateway/api-token in SSM, signs it
#     with VAR_TOKEN_SIGNING_KEY_FILE, seals it with VAR_KMS_KEY_ARN, and
#     writes the result to /var/gateway/api-token-sealed in SSM. No image
#     rebuild needed afterward — see tools/seal_api_token.py.
provision-api-token:
	@test -n "$(VAR_TOKEN_SIGNING_KEY_FILE)" || { echo "set VAR_TOKEN_SIGNING_KEY_FILE (see 'make gen-token-signing-key')" >&2; exit 1; }
	python3 tools/seal_api_token.py --seal \
	  --key-id $(VAR_KMS_KEY_ARN) \
	  --signing-key-file $(VAR_TOKEN_SIGNING_KEY_FILE) \
	  --token-ssm-param /var/gateway/api-token \
	  --out-ssm-param /var/gateway/api-token-sealed \
	  --region $(AWS_DEFAULT_REGION)

# 8e. Install the KMS proxy + enclave services on the parent EC2 instance (requires sudo)
install-proxy:
	sudo mkdir -p /opt/var
	sudo cp src/host/proxy.py src/host/requirements.txt /opt/var/
	sudo cp src/host/run-enclave.sh src/host/hibernate-enclave.sh /opt/var/
	sudo chmod +x /opt/var/run-enclave.sh /opt/var/hibernate-enclave.sh
	sudo pip3 install --quiet -r /opt/var/requirements.txt
	sudo useradd --system --no-create-home var-proxy 2>/dev/null || true
	sudo install -d -m 0755 /var/lib/var
	# umask 022 (not 077): var-kms-proxy runs as the unprivileged var-proxy
	# user and must be able to read this file. It's ciphertext -- its
	# confidentiality comes from kms:Decrypt's PCR0 attestation gate, not
	# from file permissions -- so world-readable is fine, same as resume.bin.
	@sudo sh -c 'umask 022; aws ssm get-parameter --name /var/gateway/api-token-sealed --with-decryption --region $(AWS_DEFAULT_REGION) --query Parameter.Value --output text 2>/dev/null | base64 -d > /var/lib/var/api-token.sealed' || true
	sudo cp src/host/var-kms-proxy.service /etc/systemd/system/
	sudo cp src/host/var-enclave.service   /etc/systemd/system/
	sudo systemctl daemon-reload
	sudo systemctl enable --now var-kms-proxy
	sudo systemctl enable var-enclave
	@echo "var-kms-proxy started; var-enclave enabled (start manually after placing var.eif)."
	@echo "  sudo cp var.eif /opt/var/"
	@echo "  sudo systemctl start var-enclave"
	@echo "If /var/gateway/api-token-sealed wasn't in SSM yet, run 'make provision-api-token' first, then 'sudo systemctl restart var-kms-proxy'."

# 8f. Install the production gateway proxy on the parent EC2 instance (requires sudo)
#     Unlike `run-bridge` (dev/operator, manual, requires VAR_BRIDGE_DEV=1), this
#     runs unattended under systemd. Binds 127.0.0.1:8765 only — a TLS-terminating
#     reverse proxy for external traffic is separate, not-yet-built work.
install-gateway-proxy:
	sudo mkdir -p /opt/var
	sudo cp src/host/gateway_proxy.py /opt/var/
	sudo cp src/host/var-gateway-proxy.service /etc/systemd/system/
	sudo systemctl daemon-reload
	sudo systemctl enable --now var-gateway-proxy
	@echo "var-gateway-proxy enabled. sudo journalctl -u var-gateway-proxy -f to watch it."

install-cloudflared:
	@test -n "$(CLOUDFLARE_TUNNEL_TOKEN)" || { echo "CLOUDFLARE_TUNNEL_TOKEN is empty — populate /var/gateway/cloudflare-tunnel-token in SSM" >&2; exit 1; }
	tmp=$$(mktemp -d) && \
	  curl -fsSL -o "$$tmp/cloudflared" \
	    https://github.com/cloudflare/cloudflared/releases/download/$(CLOUDFLARED_VERSION)/cloudflared-linux-$(CLOUDFLARED_ARCH) && \
	  echo "$(CLOUDFLARED_SHA256_$(CLOUDFLARED_ARCH))  $$tmp/cloudflared" | sha256sum -c - && \
	  sudo install -m 0755 "$$tmp/cloudflared" /usr/local/bin/cloudflared && \
	  rm -rf "$$tmp"
	sudo useradd --system --no-create-home var-cloudflared 2>/dev/null || true
	sudo install -d -m 0755 /etc/cloudflared
	@sudo sh -c 'umask 077; printf "TUNNEL_TOKEN=%s\n" "$$(aws ssm get-parameter --name /var/gateway/cloudflare-tunnel-token --with-decryption --region $(AWS_DEFAULT_REGION) --query Parameter.Value --output text)" > /etc/cloudflared/tunnel.env'
	sudo cp src/host/var-cloudflared.service /etc/systemd/system/
	sudo systemctl daemon-reload
	sudo systemctl enable --now var-cloudflared
	@echo "var-cloudflared enabled. sudo journalctl -u var-cloudflared -f to watch it."

# 9a. Install the health-check timer on the parent EC2 instance (requires sudo)
install-health-check:
	sudo mkdir -p /opt/var
	sudo cp src/host/var-health-check.py /opt/var/
	sudo cp src/host/var-health-check.service /etc/systemd/system/
	sudo cp src/host/var-health-check.timer   /etc/systemd/system/
	sudo systemctl daemon-reload
	sudo systemctl enable --now var-health-check.timer
	@echo "Health-check timer enabled. First check fires ~90 s after next boot."
	@echo "  sudo journalctl -u var-health -f"
	@echo "Run 'make create-alarm' to wire up the CloudWatch alarm."

# 9b. Create the CloudWatch alarm (fires after two consecutive UNHEALTHY readings)
#     Add --alarm-actions arn:aws:sns:... to page on-call.
create-alarm:
	aws cloudwatch put-metric-alarm \
	  --alarm-name          var-enclave-health \
	  --alarm-description   "VAR enclave unreachable or unhealthy" \
	  --namespace           VAR \
	  --metric-name         EnclaveHealth \
	  --statistic           Minimum \
	  --period              120 \
	  --threshold           1 \
	  --comparison-operator LessThanThreshold \
	  --evaluation-periods  2 \
	  --treat-missing-data  breaching \
	  --region              $(AWS_DEFAULT_REGION)
	@echo "Alarm 'var-enclave-health' created."
	@echo "Add --alarm-actions <SNS_ARN> to page on-call on state change."

# 10. Run all tests (Zig unit tests + Python pytest suites)
test:
	zig build test
	pytest src/host/tests/ src/agent/tests/ tests/ -v

# 10. Remove build artefacts
clean:
	rm -rf zig-out zig-cache .zig-cache $(EIF_PATH)
