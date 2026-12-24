import yaml


def run(path):
    with open(path) as f:
        spec = yaml.safe_load(f)
    return render(spec)


def render(spec):
    return "\n".join(f"{k}: {v}" for k, v in spec.items())


def legacy_import(text):
    # kept for the 2019 report format; nothing calls it any more
    return yaml.load(text, Loader=yaml.FullLoader)


if __name__ == "__main__":
    import sys
    print(run(sys.argv[1]))
