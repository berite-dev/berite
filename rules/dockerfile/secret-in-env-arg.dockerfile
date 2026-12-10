FROM alpine:3.22
# ruleid: berite.dockerfile.secret-in-env-arg
ARG NPM_TOKEN
# ruleid: berite.dockerfile.secret-in-env-arg
ARG DB_PASSWORD=changeit
# ruleid: berite.dockerfile.secret-in-env-arg
ENV AWS_SECRET_ACCESS_KEY=abc
# ruleid: berite.dockerfile.secret-in-env-arg
ENV API_KEY placeholder
# ok: berite.dockerfile.secret-in-env-arg
ENV DB_PASSWORD_FILE=/run/secrets/db_password
# ok: berite.dockerfile.secret-in-env-arg
ARG TOKEN_URL=https://auth.example.test/token
# ok: berite.dockerfile.secret-in-env-arg
ENV PATH=/usr/local/bin:$PATH
# ok: berite.dockerfile.secret-in-env-arg
RUN --mount=type=secret,id=npm_token NPM_TOKEN=$(cat /run/secrets/npm_token) npm ci
