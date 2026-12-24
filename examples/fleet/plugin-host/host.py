import importlib

import yaml


def load_plugins(names):
    for name in names:
        mod = importlib.import_module(f"plugins.{name}")
        mod.register()


def settings(path):
    return yaml.safe_load(open(path))


if __name__ == "__main__":
    load_plugins(settings("plugins.yml")["enabled"])
