import yaml


def parse_cart(body):
    return _load(body)


def _load(text):
    return yaml.load(text, Loader=yaml.FullLoader)
