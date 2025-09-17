import pandas as pd
import sys

RAW_FILE = "raw_dataset.csv"
CLEAN_FILE = "my_dataset.csv"

try:
    df = pd.read_csv(RAW_FILE)
except Exception as e:
    print(f"Error reading {RAW_FILE}: {e}. Did tshark run correctly?")
    sys.exit(1)

# Rename tshark's columns
df.columns = ['frame_len_str', 'wlan_type_hex', 'signal_dbm_str']

# --- Feature Engineering ---

# 1. Clean frame.len
df['frame_len'] = pd.to_numeric(df['frame_len_str'], errors='coerce').fillna(0)

# 2. Convert hex wlan.fc.type_subtype to an integer
# (e.g., '0x08' -> 8)
df['wlan_type'] = df['wlan_type_hex'].apply(
    lambda x: int(str(x), 16) if pd.notna(x) else 0
)

# 3. Clean signal strength
# (e.g., '-50,-52' -> -50). Take the first value.
df['signal_dbm'] = df['signal_dbm_str'].apply(
    lambda x: str(x).split(',')[0] if pd.notna(x) else -100
)
df['signal_dbm'] = pd.to_numeric(df['signal_dbm'], errors='coerce').fillna(-100)

# --- Final Dataset ---
# Select our new, clean columns
final_df = df[['frame_len', 'wlan_type', 'signal_dbm']]
final_df['label'] = 0

final_df.to_csv(CLEAN_FILE, index=False)
print(f"✅ Cleaned data saved to '{CLEAN_FILE}'.")
print("➡️ Next step: Manually edit 'my_dataset.csv' to add your 1s for anomaly labels.")