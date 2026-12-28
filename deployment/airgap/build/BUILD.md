# Build the air-gap bundle (internet-connected server)

This kit builds the Container Migration Platform images **once, on a server with internet access**, and packs
them into one file for the air-gapped server. Nothing is downloaded on the air-gapped server.

```
 internet server                                   air-gapped server
 ───────────────                                   ─────────────────
 cmp-source-<v>.tar.gz                             cmp-airgap-<v>.tar.gz
   ./build-airgap.sh  ── docker build/save ──►        ./install.sh  (docker load + start)
   = dist/cmp-airgap-<v>.tar.gz   ── copy (USB, transfer zone) ──►
```

## 1. Prerequisites (internet server)

| | |
|---|---|
| OS | Any Linux x86_64 (RHEL/Rocky/Alma 8-9, Ubuntu 20.04+, Debian 11+) |
| Docker | Docker Engine 20.10+ (BuildKit), or Podman with `DOCKER=podman` |
| Access | Docker Hub (base images), pypi.org (Python packages), registry.npmjs.org (UI packages) — or internal mirrors, see below |
| Disk | ~6 GB free |
| Tools | `bash`, `tar`, `gzip`, `sha256sum` |

The air-gapped server must also be **x86_64** (the default target). For another architecture set
`CMP_PLATFORM`, e.g. `CMP_PLATFORM=linux/arm64` (needs QEMU/binfmt on an x86 build server).

## 2. Build

```bash
sha256sum -c cmp-source-<v>.tar.gz.sha256        # verify the kit you received
tar -xzf cmp-source-<v>.tar.gz
cd cmp-source-<v>
./build-airgap.sh
```

The script:
1. pulls the base images (`python:3.11-slim`, `node:20-alpine`, `nginxinc/nginx-unprivileged:1.27-alpine`, `postgres:16-alpine`);
2. builds `cmp-backend:<v>` — Python packages exactly as pinned in `backend/requirements.lock`;
3. builds `cmp-frontend:<v>` — the web UI from `frontend/package-lock.json`, served by nginx;
4. checks the images (architecture; the backend starts its imports **with networking disabled**; nginx config);
5. saves the three images into one archive and packs it with the install scripts and guide.

Result (about 250–350 MB):

```
dist/cmp-airgap-<v>.tar.gz
dist/cmp-airgap-<v>.tar.gz.sha256
dist/DEPLOY-<v>.md          <- installation guide for the air-gapped server (also inside the bundle)
```

The build takes 5–15 minutes depending on the network.

### Proxy or internal mirrors

```bash
export HTTPS_PROXY=http://proxy.example.local:3128 HTTP_PROXY=$HTTPS_PROXY NO_PROXY=localhost
export PIP_INDEX_URL=https://nexus.example.local/repository/pypi/simple
export NPM_CONFIG_REGISTRY=https://nexus.example.local/repository/npm/
export CMP_PYTHON_IMAGE=nexus.example.local/library/python:3.11-slim     # etc. for NODE / NGINX / POSTGRES
./build-airgap.sh
```

Docker itself also needs the proxy to pull images (`/etc/systemd/system/docker.service.d/http-proxy.conf`).

## 3. Transfer

Copy **both** files to the air-gapped server through your approved transfer path:

```
cmp-airgap-<v>.tar.gz
cmp-airgap-<v>.tar.gz.sha256
```

Then follow `DEPLOY-<v>.md` (in short: `sha256sum -c …sha256 && tar -xzf … && cd cmp-airgap-<v> && ./install.sh`).

## Troubleshooting

| Message | Fix |
|---|---|
| `cannot talk to the Docker daemon` | `sudo usermod -aG docker $USER` and log in again, or `DOCKER='sudo docker' ./build-airgap.sh` |
| `pull access denied` / timeouts while pulling | Docker Hub not reachable: configure the Docker proxy or set `CMP_*_IMAGE` to your mirror |
| `pip ... Could not find a version` | PyPI not reachable from the build: set `HTTPS_PROXY` or `PIP_INDEX_URL` |
| `npm ERR! network` | set `HTTPS_PROXY` or `NPM_CONFIG_REGISTRY` |
| `... is arm64, expected amd64` | building on ARM (e.g. Apple Silicon): install QEMU/binfmt, or build on an x86_64 server |
| `only N GB free` | free space for `/var/lib/docker` and the `dist/` folder |

Re-running `./build-airgap.sh` is safe; Docker reuses cached layers. Clean up afterwards with
`docker image rm cmp-backend:<v> cmp-frontend:<v>` and `docker builder prune`.
