# Local NEAR AI private bridge endpoint image. No entrypoint: the host starts it with sleep and explicit caps.
FROM --platform=linux/arm64 node@sha256:49f7adaf9f1574bc45c20ea317139b39a59d7e758d0e93745e112fd85cb42623
RUN apt-get update && apt-get install -y --no-install-recommends python3 procps iproute2 nftables util-linux jq && rm -rf /var/lib/apt/lists/*
WORKDIR /opt/near
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts --omit=dev --no-audit --no-fund && rm -rf /root/.npm
COPY bridge.mjs catalog.mjs chat.mjs inference.mjs transport.mjs launcher-linux.py ./
COPY test/isolation/egress.sh endpoint/serve.py endpoint/relay.py ./
RUN test "$(ls /opt/near/*.mjs | wc -l)" = 5 && chmod -R a+rX,go-w /opt/near
