<div align="center">

<img src="docs/screenshots/logo.svg" alt="" width="72" height="72" />

# Docker to OpenShift

**Migrate running Docker and Docker Compose applications to Red Hat OpenShift:
no image rebuilds, no leaked secrets, no internet access required.**

[![CI](https://github.com/mkamranr/docker-to-openshift/actions/workflows/ci.yml/badge.svg)](https://github.com/mkamranr/docker-to-openshift/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/mkamranr/docker-to-openshift?color=4f46e5)](https://github.com/mkamranr/docker-to-openshift/releases/latest)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![GHCR](https://img.shields.io/badge/GHCR-images-2496ED?logo=docker&logoColor=white)](https://github.com/mkamranr?tab=packages&repo_name=docker-to-openshift)
<br/>
![Python](https://img.shields.io/badge/Python-3.11-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?logo=fastapi&logoColor=white)
![React](https://img.shields.io/badge/React-18-61DAFB?logo=react&logoColor=black)
![TypeScript](https://img.shields.io/badge/TypeScript-3178C6?logo=typescript&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16-4169E1?logo=postgresql&logoColor=white)
![OpenShift](https://img.shields.io/badge/Target-OpenShift-EE0000?logo=redhatopenshift&logoColor=white)

[Features](#features) · [Quick start](#quick-start) · [Air-gapped install](#air-gapped-installation) · [Development](#development) · [Contributing](#contributing)

</div>

<p align="center">
  <img src="docs/screenshots/dashboard.png" alt="Dashboard: Docker servers, discovered containers, migration pipeline, recent activity and server health" width="900" />
</p>

## Overview

Moving Docker Compose stacks to OpenShift usually means writing every Deployment, Service, Route,
PVC and Secret by hand. You read `docker inspect` output, chase environment variables across several
Compose and `.env` files, translate health checks and `depends_on`, and make each workload pass
OpenShift's `restricted-v2` security policy. It is slow, easy to get subtly wrong, and secrets end
up in YAML files and chat messages.

This platform makes that migration **repeatable, reviewable and safe**. It reads what is actually
running, explains what needs attention, and produces OpenShift YAML that is ready to apply, with
secrets left as placeholders and every step recorded. It runs entirely on your own servers and needs
no internet access, so it fits air-gapped networks where SaaS tools are not an option.

## Features

| | |
|---|---|
| 🔌 **Connects in one command** | Add a Docker server by running one command on it. The platform creates its own per-server SSH key, and the server reports its host keys so the connection is verified without comparing fingerprints by hand. |
| 🧭 **Guides every migration** | A dashboard shows servers, discovered containers, the migration pipeline and recent activity. A six-step wizard takes one application from *Select source* to *Analyze* (compatibility score), *Configure target*, *Generate*, *Validate* and *Export*. |
| 🔍 **Discovers** | Connects to Docker servers over SSH (strict host-key verification, read-only allow-listed commands) and inventories running containers, images, volumes, networks and their Compose projects. |
| 🧩 **Understands Compose** | Merges multi-file Compose projects with interpolation, profiles and overrides, and resolves each service's environment with full provenance: where every value came from. |
| 🛡️ **Protects secrets** | Classifies sensitive values, masks them everywhere in the UI, encrypts them at rest and emits per-key `secretKeyRef` placeholders. Plaintext never reaches manifests, logs or reports. |
| ✅ **Checks compatibility** | Deterministic rules flag what will break on OpenShift (root users, privileged mode, host paths, missing health checks or resources) with the exact source file. |
| ⚙️ **Generates OpenShift YAML** | Deployments/StatefulSets, Services, Routes or MetalLB LoadBalancers, PVCs, ConfigMaps and Secret templates, wait-for init containers from `depends_on`, and liveness/readiness probes from Docker health checks. By default the YAML comes as numbered files, one per deployment step (`01-namespace`, `02-pvc`, `03-secret`, `04-db`, `05-db-service`, `06-code-loader`, `07-deployment`, `08-app-service`); steps that don't apply are left out. Each file's header has the exact `oc` commands. **Images are reused, never rebuilt.** |
| 🔒 **Validates and approves** | Offline schema and `restricted-v2` security validation, four-eyes approval bound to the manifest digest, and an exportable migration package. |
| 👥 **Fits the enterprise** | Active Directory sign-in (no service account needed), six roles, a full audit log, and optional AI explanations through a self-hosted LLM (vLLM, Ollama or any OpenAI-compatible endpoint). |

> [!NOTE]
> The generated manifests target **OpenShift**. Workloads, Services, ConfigMaps, Secrets and PVCs are
> standard Kubernetes, but external access uses OpenShift `Route`s and the security settings assume
> the `restricted-v2` SCC.

## Screenshots

<table>
  <tr>
    <td width="50%"><img src="docs/screenshots/migrate.png" alt="Migrate wizard step 1: choose a Docker server and a Compose application" /><p align="center"><sub>Six-step wizard: pick a server and an application</sub></p></td>
    <td width="50%"><img src="docs/screenshots/analyze.png" alt="Migrate wizard step 2: compatibility score and findings" /><p align="center"><sub>Compatibility score, warnings and blockers</sub></p></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/screenshots/servers.png" alt="Docker servers with connection status and discovered containers" /><p align="center"><sub>Docker servers and discovered containers</sub></p></td>
    <td width="50%"><img src="docs/screenshots/project.png" alt="Compatibility findings for a Compose project" /><p align="center"><sub>Compatibility findings with source references</sub></p></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/screenshots/users.png" alt="User management with roles" /><p align="center"><sub>User management and roles</sub></p></td>
    <td width="50%"><img src="docs/screenshots/directory.png" alt="Active Directory settings" /><p align="center"><sub>Active Directory sign-in, no service account</sub></p></td>
  </tr>
</table>

## How it works

```mermaid
flowchart LR
    A[Docker servers] -- "SSH, read-only" --> B(Discovery)
    C[Compose files + .env] --> D(Application model)
    B --> D
    D --> E(Compatibility rules)
    E --> F(Planner + renderer)
    F --> G(Validation + approval)
    G --> H[[OpenShift YAML<br/>+ Secret templates]]
```

| Component | Technology |
|---|---|
| API and job worker | Python 3.11, FastAPI, SQLAlchemy 2, Alembic, Paramiko, ldap3 |
| Web UI | React 18, TypeScript, Vite, Tailwind CSS (served by unprivileged nginx) |
| Database | PostgreSQL 16 |
| Packaging | Docker images on GHCR, or an offline bundle where nothing is downloaded at runtime |

## Quick start

On any Linux host with Docker Engine and the Compose plugin, run the published images from GitHub
Container Registry:

```bash
git clone https://github.com/mkamranr/docker-to-openshift.git
cd docker-to-openshift
cp .env.example deployment/.env
```

Edit `deployment/.env`:

```bash
CMP_POSTGRES_PASSWORD=<a strong password>
CMP_MASTER_KEY=<output of: python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())">
CMP_BOOTSTRAP_ADMIN_PASSWORD=<initial admin password>
CMP_BACKEND_IMAGE=ghcr.io/mkamranr/docker-to-openshift-backend:1.3.0
CMP_FRONTEND_IMAGE=ghcr.io/mkamranr/docker-to-openshift-frontend:1.3.0
```

Then start it:

```bash
make up    # docker compose -f deployment/docker-compose.yml --env-file deployment/.env up -d
```

Open `http://localhost:8080` and sign in as `admin`. **Back up `deployment/.env`**: losing
`CMP_MASTER_KEY` makes stored secrets unreadable.

## Air-gapped installation

The images are built **once on a machine with internet access** and carried to the air-gapped
server as a single archive.

```mermaid
flowchart LR
    R[This repository] -- make-source-kit.sh --> S[cmp-source-VERSION.tar.gz]
    S -- "build-airgap.sh (internet server)" --> B[cmp-airgap-VERSION.tar.gz]
    B -- "transfer + install.sh" --> P[Running platform]
```

**1. Create the source kit** (any machine with bash):

```bash
deployment/make-source-kit.sh 1.3.0
# -> dist/cmp-source-1.3.0.tar.gz, .sha256 and BUILD-1.3.0.md
```

**2. Build the images** on a Linux x86_64 server with Docker 20.10+ and access to Docker Hub, PyPI
and npm (or internal mirrors; see [`BUILD.md`](deployment/airgap/build/BUILD.md)):

```bash
sha256sum -c cmp-source-1.3.0.tar.gz.sha256
tar -xzf cmp-source-1.3.0.tar.gz && cd cmp-source-1.3.0
./build-airgap.sh
# -> dist/cmp-airgap-1.3.0.tar.gz (+ .sha256): backend, web UI and PostgreSQL images
```

**3. Install on the air-gapped server** (Linux x86_64 with Docker Engine and the Compose plugin).
Copy both files over, then:

```bash
sha256sum -c cmp-airgap-1.3.0.tar.gz.sha256
tar -xzf cmp-airgap-1.3.0.tar.gz && cd cmp-airgap-1.3.0
./install.sh        # verifies files, generates .env secrets, docker load, starts, waits until healthy
./smoke-test.sh     # optional end-to-end check
```

Open `http://<server>:8080` and sign in as `admin` (password: `grep ADMIN_PASSWORD .env`).
**Back up `.env`**: it holds the database password and the encryption key for stored secrets.

The full operator guide (upgrades, backup and restore, uninstall, troubleshooting) is
[`DEPLOY.md`](deployment/airgap/bundle/DEPLOY.md), which also ships inside the bundle.

## Configuration

| Task | Where |
|---|---|
| HTTPS (recommended) | Put `tls.crt` and `tls.key` in `certs/` and run `./install.sh` again |
| Different ports | Edit `CMP_UI_BIND`, `CMP_UI_TLS_BIND` or `CMP_API_BIND` in `.env`, run `./install.sh` |
| Add Docker servers | **Docker servers → Add server**, then run the command shown on each server (including this one) |
| Active Directory sign-in | **Settings → Active Directory**: domain controllers, domain, default role, **Test connection**, enable |
| Roles | **Users**: change roles, deactivate accounts, add local users |
| Image registry for generated YAML | **Settings → Image registry** |
| AI explanations (optional) | **AI providers** |

## Development

```bash
# Backend (Python 3.11 + uv)
make setup && make test

# Frontend (Node 20)
make web-setup && make web-test

# Run locally: API on :8000, UI on :5173
make migrate && make run
make web-dev
```

Set `CMP_DATABASE_URL`, `CMP_MASTER_KEY` and `CMP_BOOTSTRAP_ADMIN_PASSWORD` in the environment
(see [`.env.example`](.env.example)). CI runs the backend tests, the frontend type check, tests and
build, and both Docker builds on every pull request.

## Contributing

Contributions are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md) first. To report a
security issue, follow [SECURITY.md](SECURITY.md) instead of opening a public issue.

## License

Licensed under the [Apache License 2.0](LICENSE). Copyright 2026 Mohammad Kamran Rafi. See [NOTICE](NOTICE).
