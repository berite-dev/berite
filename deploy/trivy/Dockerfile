# syntax=docker/dockerfile:1
# Berite's Trivy image: upstream aquasec/trivy:0.77.0 is Alpine with a shell, curl and OpenSSL (grype: 6 high, all
# OpenSSL, which Trivy never calls). Its static Go binary is clean, so we copy that binary (same Apache-2.0
# release, pinned by digest: Trivy's 2026 release-tag compromise is why a tag alone isn't trusted) onto distroless static.
# Build: docker compose build trivy (or: docker build -t berite-trivy:0.77.0 deploy/trivy)
# Gate:  grype docker:berite-trivy:0.77.0 --fail-on high

FROM docker.io/aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36 AS upstream

# Berite only runs `trivy config` offline on a checks bundle dbupdate downloaded: no shell, CA certs or git needed.
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=upstream /usr/local/bin/trivy /trivy
ENV TRIVY_DISABLE_TELEMETRY=true TRIVY_SKIP_VERSION_CHECK=true TRIVY_SKIP_CHECK_UPDATE=true
# distroless' /home/nonroot is 0700: the sandbox runs as another uid and Trivy's ./trivy.yaml lookup there is a fatal
# EACCES (ENOENT is fine)
WORKDIR /
USER 65532:65532
ENTRYPOINT ["/trivy"]
