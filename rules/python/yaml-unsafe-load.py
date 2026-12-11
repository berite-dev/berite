import yaml
from yaml import SafeLoader


def read(doc):
    # ruleid: berite.python.yaml-unsafe-load
    a = yaml.load(doc)
    # ruleid: berite.python.yaml-unsafe-load
    b = yaml.load(doc, Loader=yaml.Loader)
    # ruleid: berite.python.yaml-unsafe-load
    c = yaml.unsafe_load(doc)
    # ok: berite.python.yaml-unsafe-load
    d = yaml.safe_load(doc)
    # ok: berite.python.yaml-unsafe-load
    e = yaml.load(doc, Loader=yaml.SafeLoader)
    # ok: berite.python.yaml-unsafe-load
    f = yaml.load(doc, Loader=SafeLoader)
    return a, b, c, d, e, f
