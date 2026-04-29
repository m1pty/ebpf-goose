import argparse

def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser()

    p.add_argument("--bpf", default="bpf.c", help="Path to BPF C source (default: bpf.c)")
    p.add_argument("--log", default="log.csv", help="CSV log path (default: log.csv)")

    p.add_argument(
        "--kill-by-comm",
        action="store_true",
        help="Also kill processes with the same comm, but only if cmdline signature matches (prevents killing all python)"
    )

    p.add_argument("--generate-decoys", action="store_true", help="Run decoy_placer before starting detector")
    p.add_argument("--decoy-placer", default="./decoy_placer", help="Path to decoy_placer binary (default: ./decoy_placer)")
    p.add_argument(
        "--decoy-config", default="/etc/decoy_placer/decoy_config.json",
        help="Config JSON for decoy_placer and for xattr scan (default: /etc/decoy_placer/decoy_config.json)"
    )
    p.add_argument(
        "--decoy-list-out", default="decoys.list",
        help="Where to save detected decoy objects list (default: decoys.list)"
    )

    p.add_argument(
        "roots", nargs="+",
        help="Root directories to protect/scan (passed to decoy_placer as well)"
    )

    return p.parse_args()