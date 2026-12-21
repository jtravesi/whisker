import pickle
import yaml


def load(request):
    body = request.data
    # ruleid: py-unsafe-deserialization
    obj = pickle.loads(body)
    # ruleid: py-unsafe-deserialization
    cfg = yaml.load(body, Loader=yaml.Loader)
    # ruleid: py-unsafe-deserialization
    cfg = yaml.load(body)
    # ruleid: py-unsafe-deserialization
    cfg = yaml.unsafe_load(body)
    # ok: py-unsafe-deserialization
    cfg = yaml.safe_load(body)
    # ok: py-unsafe-deserialization
    cfg = yaml.load(body, Loader=yaml.SafeLoader)
    # ok: py-unsafe-deserialization
    import json
    data = json.loads(body)
