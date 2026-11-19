# syntax=docker/dockerfile:1
# Berite's Trivy image (D35): upstream aquasec/trivy:0.76.2 is Alpine with a shell, curl and OpenSSL (grype: 1 critical
# + 9 high, all OS packages Trivy never calls). Its static Go binary is clean, so we copy that binary (same Apache-2.0
# release, pinned by digest: Trivy's 2026 release-tag compromise is why a tag alone isn't trusted) onto distroless static.
# Build: docker compose build trivy (or: docker build -t berite-trivy:0.76.2 deploy/trivy)
# Gate:  grype docker:berite-trivy:0.76.2 --fail-on high -c deploy/trivy/grype.yaml (compress 1.20.1 until upstream ships the fix)

FROM docker.io/aquasec/trivy:0.76.2@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb AS upstream

# Berite only runs `trivy config` offline on a checks bundle dbupdate downloaded: no shell, CA certs or git needed.
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=upstream /usr/local/bin/trivy /trivy
ENV TRIVY_DISABLE_TELEMETRY=true TRIVY_SKIP_VERSION_CHECK=true TRIVY_SKIP_CHECK_UPDATE=true
# distroless' /home/nonroot is 0700: the sandbox runs as another uid and Trivy's ./trivy.yaml lookup there is a fatal
# EACCES (ENOENT is fine)
WORKDIR /
USER 65532:65532
ENTRYPOINT ["/trivy"]
