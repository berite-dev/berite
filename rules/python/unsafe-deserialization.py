import json
import pickle

import numpy as np
import pandas as pd
import torch


def load(blob, path):
    # ruleid: berite.python.unsafe-deserialization
    obj = pickle.loads(blob)
    with open(path, "rb") as f:
        # ruleid: berite.python.unsafe-deserialization
        obj2 = pickle.load(f)
    # ruleid: berite.python.unsafe-deserialization
    frame = pd.read_pickle(path)
    # ruleid: berite.python.unsafe-deserialization
    arr = np.load(path, allow_pickle=True)
    # ruleid: berite.python.unsafe-deserialization
    model = torch.load(path)
    # ok: berite.python.unsafe-deserialization
    weights = torch.load(path, weights_only=True)
    # ok: berite.python.unsafe-deserialization
    data = json.loads(blob)
    # ok: berite.python.unsafe-deserialization
    arr2 = np.load(path)
    # ok: berite.python.unsafe-deserialization
    out = pickle.dumps(data)
    return obj, obj2, frame, arr, model, weights, arr2, out
