# Collector lab environment — pending build and acceptance

Separate image for Bash pipeline compatibility checks. No scanner runs automatically.

Pinned baseline: zmap/zgrab2 v0.1.8 and ProjectDiscovery/httpx v1.7.1, built from their official Go modules. These are compatibility candidates, not a claim of latest or production-approved versions. Base images and Debian packages are not digest/snapshot pinned yet; save image ID/digest, package inventory and binary hashes before a measurement run. Compiler module provenance is copied into the image.

`tls_checker` source candidate identified: https://github.com/sinnet3000/tls_checker, commit `0fe9bde0e669175331bb316614ffefcc425a4a9f`. Its CLI flags and CN/ALPN text format match the existing script; the historical binary/version is still unknown. Build uses Go 1.26.1 in a separate stage and retains its AGPL-3.0 license and build provenance. This supplies a reproducible source candidate, not runtime or adapter acceptance.

From PowerShell:

```powershell
Set-Location <repo>/legacy
docker build --progress plain -t tls-vn-collector:lab -f collector/Dockerfile collector
New-Item -ItemType Directory -Force artifacts/collector-preflight | Out-Null
$evidencePath = (Resolve-Path artifacts/collector-preflight).Path
docker run --rm --network none --mount "type=bind,source=$evidencePath,target=/work/preflight" tls-vn-collector:lab
docker image inspect tls-vn-collector:lab --format '{{.Id}}'
```

Preflight retains stdout/stderr/exit status, package versions and hashes. Nonzero exit must be investigated; some CLI help implementations also exit nonzero. No domain input is passed.

Next acceptance gate: build pinned tools and run each engine against known local TLS/HTTP cases; assert redirect is not followed, pinning/SNI and same-session linkage; preserve raw outputs and map unsupported fields to unknown. The current preflight checks tool availability only. Removing HTTPX follow-redirects and its user-specific executable path does not by itself implement all DESIGN_SPEC HTTP profile requirements.

Docker execution through the agent was denied by LeanCTX in this session. Build/runtime and adapter mapping remain unverified until the commands above execute successfully and local probe fixtures pass.
