# data_loader_cic.py
# Purpose: read the CIC-IDS2017 CSV files, clean them, and split them into
# train / test, keeping some attack types completely OUT of training ("novel").
#
# First look at your real headers:
#     python data_loader_cic.py --inspect
# Then check the split without training anything:
#     python data_loader_cic.py
#
# We never type the feature names in this file. Whatever numeric columns your CSVs
# contain (minus the identifiers below) become the features.

import argparse
import glob
import os
import sys

import numpy as np
import pandas as pd

from attack_mapping import cic_category

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DEFAULT_FOLDER = os.path.join(BASE_DIR, "data", "cicids2017")

LABEL_COLUMN = "Label"
TIME_COLUMN = "Timestamp"
# Columns that identify one particular lab machine or moment. A model could "cheat"
# by memorising them, and they would not mean the same thing on another network.
IDENTIFIER_COLUMNS = ["Flow ID", "Source IP", "Destination IP", "Source Port", "Timestamp"]

# ---------------- Settings you can change ----------------
# Labels that START with one of these are NEVER used for training (unseen-attack test).
# Every category still keeps at least one other attack type to learn from
# (Heartbleed is held out, so U2R learns only from the very few Infiltration rows).
NOVEL_LABEL_PREFIXES = ["DDoS", "Web Attack", "Bot", "Heartbleed"]
TRAIN_FRACTION = 0.7       # of each other label: the EARLIEST 70% train, the rest test
# ---------------------------------------------------------

DAYS = ["monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"]


def file_order(path):
    """Sort key that puts the files in the order they were captured, using the file name."""
    name = os.path.basename(path).lower()
    day = next((i for i, d in enumerate(DAYS) if d in name), len(DAYS))
    half = 2 if "afternoon" in name else 1 if "morning" in name else 0
    return (day, half, name)


def find_csv_files(folder):
    files = sorted(glob.glob(os.path.join(folder, "*.csv")), key=file_order)
    if not files:
        raise FileNotFoundError(f"No CSV files found in {folder}")
    return files


def read_csv(path, **options):
    """Read one CSV. Odd bytes (found in some "Web Attack" labels) are replaced, not fatal."""
    df = pd.read_csv(path, encoding="utf-8-sig", encoding_errors="replace",
                     low_memory=False, **options)
    df.columns = df.columns.str.strip()          # the raw files have leading spaces
    return df


def inspect(folder):
    """Print the real headers of every file, plus label counts and sample timestamps."""
    for path in find_csv_files(folder):
        with open(path, encoding="utf-8-sig", errors="replace") as f:
            raw = f.readline().rstrip("\r\n")
        print("\n=====", os.path.basename(path), "=====")
        print("Raw header line:")
        print(raw)
        df = read_csv(path)
        print(f"\n{len(df)} rows, {len(df.columns)} columns (names after stripping spaces):")
        print(list(df.columns))
        if LABEL_COLUMN in df.columns:
            print("\nLabel counts:")
            print(df[LABEL_COLUMN].value_counts().to_string())
        if TIME_COLUMN in df.columns:
            stamps = df[TIME_COLUMN].dropna()          # skip blank timestamps
            print(f"\nBlank timestamps: {len(df) - len(stamps)} of {len(df)}")
            if len(stamps):
                print("Sample timestamps:", [stamps.iloc[0], stamps.iloc[len(stamps) // 2],
                                             stamps.iloc[-1]])
        else:
            print(f"\nNo '{TIME_COLUMN}' column: row order will be used as the time order.")


def parse_times(text):
    """Turn timestamp text into real times.
    The original CIC files write day/month/year, often on a 12-hour clock WITHOUT AM/PM.
    The lab captured during office hours, so hours 1-7 are taken to mean 13:00-19:00."""
    text = text.astype(str).str.strip()
    if text.str.match(r"\d{4}-").mean() > 0.5:                 # already year-month-day
        return pd.to_datetime(text, errors="coerce", format="mixed")
    times = pd.to_datetime(text, errors="coerce", format="mixed", dayfirst=True)
    if not text.str.contains(r"[AaPp][Mm]").any():
        afternoon = times.dt.hour.between(1, 7)
        times = times.where(~afternoon, times + pd.Timedelta(hours=12))
    return times


def clean_file(df, name):
    """Clean one file's table. Returns it with an extra '_time' column."""
    if LABEL_COLUMN not in df.columns:
        raise ValueError(f"{name} has no '{LABEL_COLUMN}' column. Columns: {list(df.columns)}")
    df = df.dropna(subset=[LABEL_COLUMN]).copy()               # drop completely empty rows
    df[LABEL_COLUMN] = df[LABEL_COLUMN].astype(str).str.strip()

    if TIME_COLUMN in df.columns:
        times = parse_times(df[TIME_COLUMN])
        bad = int(times.isna().sum())
        if bad:
            print(f"  WARNING: {bad} timestamps in {name} could not be read")
    else:
        times = pd.Series(pd.NaT, index=df.index)

    wanted = {c.lower() for c in IDENTIFIER_COLUMNS}
    df = df.drop(columns=[c for c in df.columns if c.lower() in wanted])

    # If a header appears twice in a file, pandas calls the copy "Name.1". Drop exact copies.
    for column in [c for c in df.columns if c.endswith(".1")]:
        original = column[:-2]
        if original in df.columns and df[column].equals(df[original]):
            df = df.drop(columns=column)

    # Everything except the label must be a number. Text like "Infinity" becomes inf,
    # and inf becomes NaN (filled later with the TRAINING median).
    features = [c for c in df.columns if c != LABEL_COLUMN]
    numbers = df[features].apply(pd.to_numeric, errors="coerce")
    numbers = numbers.replace([np.inf, -np.inf], np.nan)
    numbers[LABEL_COLUMN] = df[LABEL_COLUMN]
    numbers["_time"] = times
    return numbers


def load_cic(folder=DEFAULT_FOLDER):
    """Load every CSV, clean it, remove duplicates, and add the label columns."""
    tables = []
    for order, path in enumerate(find_csv_files(folder)):
        name = os.path.basename(path)
        print("Reading", name)
        table = clean_file(read_csv(path), name)
        table["_file"] = order
        tables.append(table)

    columns = set(tables[0].columns)
    for table in tables[1:]:
        if set(table.columns) != columns:
            raise ValueError("The CSV files do not all have the same columns. Differences: "
                             f"{sorted(columns ^ set(table.columns))}. Use one release of the dataset.")
    df = pd.concat(tables, ignore_index=True)

    # Put rows in time order. Without timestamps this is file order, then row order.
    if df["_time"].notna().all():
        df = df.sort_values("_time", kind="stable")
        print("Rows ordered by timestamp.")
    else:
        df = df.sort_values("_file", kind="stable")
        print("Timestamps missing: rows ordered by file (day) and row position (approximate).")

    # Duplicates are removed AFTER dropping identifiers, so that flows which look the same
    # to the model can't sit in both train and test. The earliest copy is kept.
    features = [c for c in df.columns if c not in (LABEL_COLUMN, "_time", "_file")]
    before = df[LABEL_COLUMN].value_counts()
    df = df.drop_duplicates(subset=features + [LABEL_COLUMN]).reset_index(drop=True)
    after = df[LABEL_COLUMN].value_counts()
    print("\nRows per label, before and after removing duplicates:")
    print(pd.DataFrame({"before": before, "after": after}).fillna(0).astype(int).to_string())

    # Remove columns with no values at all
    empty = [c for c in features if df[c].isna().all()]
    if empty:
        print("Dropping columns with no numbers in them:", empty)
        df = df.drop(columns=empty)
        features = [c for c in features if c not in empty]
    df[features] = df[features].astype("float32")             # halves the memory used

    df["attack_name"] = df[LABEL_COLUMN]
    mapping = {label: cic_category(label) for label in df[LABEL_COLUMN].unique()}
    unknown = [label for label, category in mapping.items() if category is None]
    if unknown:
        raise ValueError(f"These labels are not mapped in attack_mapping.cic_category: {unknown}")
    df["category"] = df[LABEL_COLUMN].map(mapping)
    df["is_attack"] = (df["category"] != "Normal").astype(int)
    return df.drop(columns=["_file"]), features


def is_novel_label(label):
    return str(label).lower().startswith(tuple(p.lower() for p in NOVEL_LABEL_PREFIXES))


def time_split(df, train_fraction=TRAIN_FRACTION):
    """df must already be in time order. Returns (train, test).
      - held-out labels: ALL rows go to test (is_novel = True)
      - every other label: earliest rows -> train, latest rows -> test
    Splitting each label separately keeps every known class on both sides. (One single
    cut-off time would not work: most attacks happen on one day only.)"""
    novel = df["attack_name"].map(is_novel_label).astype(bool)
    position = df.groupby("attack_name").cumcount()                      # 0, 1, 2... in time order
    size = df.groupby("attack_name")["attack_name"].transform("size")
    in_train = ~novel & (position < np.ceil(size * train_fraction))

    train = df[in_train].copy()
    test = df[~in_train].copy()
    train["is_novel"] = False
    test["is_novel"] = novel[~in_train]
    return train.reset_index(drop=True), test.reset_index(drop=True)


if __name__ == "__main__":
    # On Windows, output sent to a file or the console may not handle the odd character
    # in the "Web Attack" labels. Print it as "?" instead of crashing.
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser()
    parser.add_argument("--data", default=DEFAULT_FOLDER, help="folder with the CSV files")
    parser.add_argument("--inspect", action="store_true", help="only print headers and labels")
    args = parser.parse_args()

    if args.inspect:
        inspect(args.data)
    else:
        table, feature_names = load_cic(args.data)
        train, test = time_split(table)
        print(f"\n{len(feature_names)} features:", feature_names)
        print("\nRows per label in train and test:")
        counts = pd.DataFrame({"train": train["attack_name"].value_counts(),
                               "test": test["attack_name"].value_counts()})
        counts["held_out"] = [is_novel_label(label) for label in counts.index]
        print(counts.fillna({"train": 0, "test": 0}).to_string())
