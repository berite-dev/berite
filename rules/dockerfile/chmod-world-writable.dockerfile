FROM alpine:3.22
# ruleid: berite.dockerfile.chmod-world-writable
RUN chmod 777 /app
# ruleid: berite.dockerfile.chmod-world-writable
RUN mkdir -p /data && chmod -R 0777 /data
# ruleid: berite.dockerfile.chmod-world-writable
RUN chmod a+rwx /usr/local/bin/tool
# ruleid: berite.dockerfile.chmod-world-writable
RUN chmod o+w /etc/app.conf
# ok: berite.dockerfile.chmod-world-writable
RUN chmod 755 /usr/local/bin/tool
# ok: berite.dockerfile.chmod-world-writable
RUN chmod -R 0750 /data && chmod +x /entrypoint.sh
# ok: berite.dockerfile.chmod-world-writable
RUN chmod 1755 /srv
# ok: berite.dockerfile.chmod-world-writable
RUN chmod g+w /data
# ok: berite.dockerfile.chmod-world-writable
RUN chmod 1777 /srv/tmp
