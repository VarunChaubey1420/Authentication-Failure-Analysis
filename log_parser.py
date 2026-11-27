import pandas as pd
from pathlib import Path


REQUIRED_COLUMNS = [
    "timestamp",
    "username",
    "ip_address",
    "event_type",
    "status"
]


def load_logs(file_path):
    """
    Load authentication logs from a CSV file.
    """

    file_path = Path(file_path)

    if not file_path.exists():
        raise FileNotFoundError(f"Log file not found: {file_path}")

    df = pd.read_csv(file_path)

    missing_columns = [
        column for column in REQUIRED_COLUMNS
        if column not in df.columns
    ]

    if missing_columns:
        raise ValueError(
            f"Missing required columns: {missing_columns}"
        )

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