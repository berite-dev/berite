FROM alpine:3.22
# ruleid: berite.dockerfile.curl-pipe-shell
RUN curl -fsSL https://get.example.test/install.sh | sh
# ruleid: berite.dockerfile.curl-pipe-shell
RUN wget -qO- https://get.example.test/i.sh | sudo -E bash -s -- --yes
# ruleid: berite.dockerfile.curl-pipe-shell
RUN apk add --no-cache curl && \
    curl -sL https://get.example.test/i.sh \
    | /bin/bash
# ok: berite.dockerfile.curl-pipe-shell
RUN curl -fsSLo /tmp/i.sh https://get.example.test/i.sh && echo "abc123  /tmp/i.sh" | sha256sum -c - && sh /tmp/i.sh
# ok: berite.dockerfile.curl-pipe-shell
RUN curl -fsSL https://get.example.test/key.asc | gpg --dearmor -o /usr/share/keyrings/x.gpg
# ok: berite.dockerfile.curl-pipe-shell
RUN curl -fsSL https://get.example.test/data.tgz | tar -xz -C /opt
