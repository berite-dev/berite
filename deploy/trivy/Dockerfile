# syntax=docker/dockerfile:1
# Berite's Trivy image (D35): upstream aquasec/trivy:0.76.1 is Alpine with a shell, curl and OpenSSL (grype: 1 critical
# + 9 high, all OS packages Trivy never calls). Its static Go binary is clean, so we copy that binary (same Apache-2.0
# release, pinned by digest: Trivy's 2026 release-tag compromise is why a tag alone isn't trusted) onto distroless static.
# Build: docker compose build trivy (or: docker build -t berite-trivy:0.76.1 deploy/trivy)
# Gate:  grype docker:berite-trivy:0.76.1 --fail-on high -c deploy/trivy/grype.yaml (go-jose 4.1.5 + compress 1.20.1 until upstream ships fixes)

FROM docker.io/aquasec/trivy:0.76.1@sha256:790fd66d1697395d8693d1acaa1ea702406a20f109b6fc7bac8db623eca6c06c AS upstream

# Berite only runs `trivy config` offline on a checks bundle dbupdate downloaded: no shell, CA certs or git needed.
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=upstream /usr/local/bin/trivy /trivy
ENV TRIVY_DISABLE_TELEMETRY=true TRIVY_SKIP_VERSION_CHECK=true TRIVY_SKIP_CHECK_UPDATE=true
# distroless' /home/nonroot is 0700: the sandbox runs as another uid and Trivy's ./trivy.yaml lookup there is a fatal
# EACCES (ENOENT is fine)
WORKDIR /
USER 65532:65532
ENTRYPOINT ["/trivy"]
