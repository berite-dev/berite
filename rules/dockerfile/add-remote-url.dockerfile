FROM alpine:3.22
# ruleid: berite.dockerfile.add-remote-url
ADD https://downloads.example.test/tool-1.2.tar.gz /opt/
# ruleid: berite.dockerfile.add-remote-url
ADD --chown=1000:1000 http://downloads.example.test/tool /usr/local/bin/tool
# ok: berite.dockerfile.add-remote-url
ADD --checksum=sha256:24454f830cdb571e2c4ad15481119c43b3cafd48dd869a9b2945d1036d1dc68d https://downloads.example.test/tool /usr/local/bin/tool
# ok: berite.dockerfile.add-remote-url
ADD vendor/tool.tar.gz /opt/
# ok: berite.dockerfile.add-remote-url
COPY https-proxy.conf /etc/
