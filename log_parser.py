import pandas as pd
from pathlib import Path

REQUIRED_COLUMNS = [
    "timestamp",
    "username",
    "ip_address",
    "event_type",
    "status"
]

def load_logs(file_source):
    if isinstance(file_source, (str, Path)):
        df = pd.read_csv(file_source)
    else:
        df = pd.read_csv(file_source)

    missing_columns = [
        column for column in REQUIRED_COLUMNS
        if column not in df.columns
    ]

    if missing_columns:
        raise ValueError(f"Missing required columns: {missing_columns}")

    df["timestamp"] = pd.to_datetime(
        df["timestamp"],
        errors="coerce"
    )

    df = df.dropna(subset=["timestamp"])

    for column in ["username", "ip_address", "event_type", "status"]:
        df[column] = df[column].astype(str).str.strip()

    df["status"] = df["status"].str.upper()
    df["event_type"] = df["event_type"].str.upper()

    df = df.sort_values(by="timestamp").reset_index(drop=True)

    return df