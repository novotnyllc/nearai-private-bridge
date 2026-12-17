# Disposable U0 test image. Build from an allowlisted context only.
FROM --platform=linux/arm64 node@sha256:49f7adaf9f1574bc45c20ea317139b39a59d7e758d0e93745e112fd85cb42623
RUN apt-get update && apt-get install -y --no-install-recommends iproute2 util-linux procps jq nftables && rm -rf /var/lib/apt/lists/*
ARG OCX_VERSION=2.100.27
ARG BUN_SHA256=354c2b049c716aca07b2e5cddb887928ac58950675d1258bb6312083917793b6
ARG OCX_SHA512=sha512-sfU1g4pkAxH5pWHENGxT1NaRbgkAR6XyNz/G0woPLXHESOK9j7+Oa1pBWlFEIsycboF1ejmCU895MFoEZBfxaQ==
WORKDIR /opt/u0/ocx
# Lifecycle scripts stay off; bun's postinstall only copies its platform binary, done by hand below.
RUN set -eu; f=$(npm pack --silent "@bitkyc08/opencodex@$OCX_VERSION"); \
  got="sha512-$(openssl dgst -sha512 -binary "$f" | base64 -w0)"; test "$got" = "$OCX_SHA512"; \
  printf '%s %s\n' "$f" "$got" > INTEGRITY; \
  npm install -g --ignore-scripts --no-audit --no-fund "./$f"; \
  d=/usr/local/lib/node_modules/@bitkyc08/opencodex/node_modules; \
  cp "$d/@oven/bun-linux-aarch64/bin/bun" "$d/bun/bin/bun.exe"; chmod 755 "$d/bun/bin/bun.exe"; \
  echo "$BUN_SHA256  $d/bun/bin/bun.exe" | sha256sum -c -; sha256sum "$d/bun/bin/bun.exe" >> INTEGRITY; rm -rf /root/.npm "$f"
WORKDIR /opt/u0/app
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund && rm -rf /root/.npm && chmod -R a+rX,go-w /opt/u0
COPY *.mjs launcher-linux.py ocx-settings.json ./
COPY harness/ /opt/u0/harness/
# Inputs copied from a host with umask 077 would otherwise be unreadable to the test users.
RUN chmod -R a+rX,go-w /opt/u0
