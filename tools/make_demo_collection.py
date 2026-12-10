"""Build the synthetic release example using the same fixtures as the end-to-end test."""

import argparse
import sys
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path, help="new directory for generated files")
    destination = parser.parse_args().destination.resolve()
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))
    from test_analyze import make_collection, write_gt

    destination.mkdir(parents=True, exist_ok=False)
    print(make_collection(destination))
    print(write_gt(destination / "ground_truth.csv"))


if __name__ == "__main__":
    main()
