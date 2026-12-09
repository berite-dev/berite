#!/bin/sh
# ruleid: berite.bash.chmod-world-writable
chmod 777 /opt/app
# ruleid: berite.bash.chmod-world-writable
chmod -R 0666 "$DATA_DIR"
# ruleid: berite.bash.chmod-world-writable
chmod a+w /usr/local/bin/hook
# ok: berite.bash.chmod-world-writable
chmod 755 /opt/app
# ok: berite.bash.chmod-world-writable
chmod 1777 /srv/shared-tmp
# ok: berite.bash.chmod-world-writable
chmod u+w,g+w config.ini
