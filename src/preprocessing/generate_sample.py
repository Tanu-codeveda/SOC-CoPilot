"""
generate_sample.py
Member 1: Reproducible Sample Dataset Generator
SOC-CoPilot — Capacity-Aware Adaptive Threat Triage

Purpose:
    Generate a small, stratified, reproducible sample from the raw UNSW-NB15 dataset
    so that tests, CI, and demonstrations can execute deterministically without
    requiring manual downloads of the full multi-megabyte training files.

Requirements:
    - Fixed random seed for 100% deterministic reproducibility
    - Stratified sampling by 'label' (and 'attack_cat' where feasible) to preserve threat distribution
    - Explicit, helpful error message if raw training file is missing
"""

import argparse
from pathlib import Path
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parents[2]
RAW_TRAIN_PATH = PROJECT_ROOT / "data" / "raw" / "UNSW_NB15_training-set.csv"
DEFAULT_SAMPLE_PATH = PROJECT_ROOT / "data" / "samples" / "sample_unsw.csv"

DEFAULT_SAMPLE_SIZE = 100
DEFAULT_RANDOM_SEED = 42


def generate_sample(
    raw_path: Path = RAW_TRAIN_PATH,
    output_path: Path = DEFAULT_SAMPLE_PATH,
    sample_size: int = DEFAULT_SAMPLE_SIZE,
    random_seed: int = DEFAULT_RANDOM_SEED,
) -> pd.DataFrame:
    """
    Generate a stratified sample from raw UNSW-NB15 training data.
    """
    if not raw_path.exists():
        raise FileNotFoundError(
            f"Raw UNSW-NB15 training file not found at: {raw_path}\n"
            "To generate a new sample from full raw data, download UNSW_NB15_training-set.csv "
            "from Kaggle (https://www.kaggle.com/datasets/mrwellsdavid/unsw-nb15) "
            "and place it in data/raw/."
        )

    df = pd.read_csv(raw_path)
    total_rows = len(df)
    target_size = min(sample_size, total_rows)

    # Stratified sampling across label
    sampled_dfs = []
    for label_val, group in df.groupby("label"):
        group_target = max(1, int(round(target_size * (len(group) / total_rows))))
        sampled_group = group.sample(
            n=min(len(group), group_target),
            random_state=random_seed
        )
        sampled_dfs.append(sampled_group)

    sample = pd.concat(sampled_dfs, axis=0).reset_index(drop=True)

    # If minor rounding mismatch, adjust deterministically
    if len(sample) > target_size:
        sample = sample.sample(n=target_size, random_state=random_seed).reset_index(drop=True)
    elif len(sample) < target_size:
        remaining_indices = df.index.difference(sample.index)
        needed = target_size - len(sample)
        filler = df.loc[remaining_indices].sample(n=needed, random_state=random_seed)
        sample = pd.concat([sample, filler], axis=0).reset_index(drop=True)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    sample.to_csv(output_path, index=False)

    print(f"Sample generated successfully at: {output_path}")
    print(f"Sample size: {len(sample)} rows (target was {target_size})")
    print(f"Label distribution:\n{sample['label'].value_counts().to_dict()}")
    if "attack_cat" in sample.columns:
        print(f"Attack category distribution:\n{sample['attack_cat'].value_counts().to_dict()}")

    return sample


def main():
    parser = argparse.ArgumentParser(
        description="Generate reproducible sample from UNSW-NB15 dataset."
    )
    parser.add_argument(
        "--raw-path", type=str, default=str(RAW_TRAIN_PATH),
        help="Path to raw UNSW-NB15 training CSV."
    )
    parser.add_argument(
        "--output-path", type=str, default=str(DEFAULT_SAMPLE_PATH),
        help="Destination path for sample CSV."
    )
    parser.add_argument(
        "--sample-size", type=int, default=DEFAULT_SAMPLE_SIZE,
        help="Number of records in the generated sample."
    )
    parser.add_argument(
        "--seed", type=int, default=DEFAULT_RANDOM_SEED,
        help="Random seed for deterministic sampling."
    )
    args = parser.parse_args()

    generate_sample(
        raw_path=Path(args.raw_path),
        output_path=Path(args.output_path),
        sample_size=args.sample_size,
        random_seed=args.seed,
    )


if __name__ == "__main__":
    main()
