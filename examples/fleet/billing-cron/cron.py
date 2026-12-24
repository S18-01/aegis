import csv
import datetime


def nightly(path):
    with open(path) as f:
        rows = list(csv.DictReader(f))
    return sum(float(r["amount"]) for r in rows), datetime.date.today()


if __name__ == "__main__":
    print(nightly("ledger.csv"))
