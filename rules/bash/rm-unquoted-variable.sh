#!/bin/bash
# ruleid: berite.bash.rm-unquoted-variable
rm -rf $BUILD_DIR/*
# ruleid: berite.bash.rm-unquoted-variable
rm -r -f /opt/releases/${OLD_RELEASE}
# ruleid: berite.bash.rm-unquoted-variable
rm -f "$LOG" $TMPFILE
# ok: berite.bash.rm-unquoted-variable
rm -rf -- "${BUILD_DIR:?}/out"
# ok: berite.bash.rm-unquoted-variable
rm -rf "$BUILD_DIR"
# ok: berite.bash.rm-unquoted-variable
rm -rf ${CACHE_DIR:?}
# ok: berite.bash.rm-unquoted-variable
rm $TMPFILE
# ok: berite.bash.rm-unquoted-variable
rm -rf ./dist
