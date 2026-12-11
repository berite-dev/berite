import os

SECRET_KEY_FILE = "/run/secrets/django"
# ruleid: berite.python.django-debug
DEBUG = True
ALLOWED_HOSTS = ["example.org"]

if os.environ.get("CI"):
    # ok: berite.python.django-debug
    DEBUG = True


def debug_toolbar(settings):
    # ok: berite.python.django-debug
    DEBUG = True
    return settings, DEBUG
