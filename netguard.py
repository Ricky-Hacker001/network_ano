#!/usr/bin/env python3

"""
NetGuard: A CLI Tool for Real-Time Network Anomaly Detection (Supervised Version)

Commands:
  train   - Train a RandomForest model on a dataset.
  attack  - Run a simulation of common network attacks (for testing).
  monitor - Run the real-time anomaly detection monitor (uses tshark).
"""

import sys
import os
import argparse
import subprocess # For running tshark
import shlex     # For safely splitting commands
from time import time
import warnings

# --- Suppress scapy warnings ---
warnings.filterwarnings("ignore", category=UserWarning)

try:
    import pandas as pd
    import numpy as np
    import joblib
    from sklearn.preprocessing import StandardScaler
    # --- NEW MODEL ---
    from sklearn.ensemble import RandomForestClassifier
    from scapy.all import (
        IP, TCP, ICMP, get_if_list, conf, get_if_addr,
        sr1, send
    )
except ImportError as e:
    print(f"Error: Missing library. Please install it using pip.")
    print(f"-> {e}")
    sys.exit(1)


# === 1. CORE FEATURE DEFINITION ===
FEATURE_COLUMNS = ['frame_len', 'wlan_type', 'signal_dbm']


# === 2. HELPER FUNCTIONS ===

def check_root():
    """Checks if the script is running with root privileges."""
    if hasattr(os, 'geteuid') and os.geteuid() != 0:
        print("🛑 Error: This operation requires root privileges.")
        print("Please run the script with 'sudo'.")
        sys.exit(1)

def list_interfaces():
    """Lists available network interfaces."""
    print("Available Network Interfaces:")
    interfaces = get_if_list()
    if not interfaces:
        print("🛑 Error: Scapy could not find any network interfaces.")
        sys.exit(1)
        
    for i, iface in enumerate(interfaces):
        print(f"  [{i}] {iface}")
    return interfaces

def get_router_ip():
    """Finds the default gateway (router) IP."""
    try:
        return conf.route.route("0.0.0.0")[2]
    except Exception:
        return None

def set_monitor_mode(iface):
    """Sets a wireless interface to monitor mode."""
    print(f"Attempting to set {iface} to monitor mode...")
    platform = sys.platform
    try:
        if platform == "linux" or platform == "linux2":
            subprocess.run(['ip', 'link', 'set', iface, 'down'], check=True, capture_output=True)
            subprocess.run(['iwconfig', iface, 'mode', 'monitor'], check=True, capture_output=True)
            subprocess.run(['ip', 'link', 'set', iface, 'up'], check=True, capture_output=True)
        elif platform == "darwin": # macOS
            subprocess.run(['ifconfig', iface, 'disassociate'], check=True, capture_output=True)
            subprocess.run(['ifconfig', iface, 'monitor'], check=True, capture_output=True)
        elif platform == "win32":
            print("⚠️ Automatic monitor mode is not supported on Windows.")
            input("Press Enter to continue...")
            return
        else:
            print(f"Unknown platform: {platform}. Skipping setup.")
            return
        print(f"✅ Interface {iface} set to monitor mode.")
    except Exception as e:
        print(f"🛑 Error setting monitor mode: {e}")
        sys.exit(1)

def set_managed_mode(iface):
    """Restores a wireless interface to managed (normal) mode."""
    print(f"\nRestoring {iface} to managed mode...")
    platform = sys.platform
    try:
        if platform == "linux" or platform == "linux2":
            subprocess.run(['ip', 'link', 'set', iface, 'down'], check=True, capture_output=True)
            subprocess.run(['iwconfig', iface, 'mode', 'managed'], check=True, capture_output=True)
            subprocess.run(['ip', 'link', 'set', iface, 'up'], check=True, capture_output=True)
        elif platform == "darwin":
            subprocess.run(['ifconfig', iface, 'disassociate'], check=True, capture_output=True)
            subprocess.run(['ifconfig', iface, '-monitor'], check=True, capture_output=True)
        else:
            return
        print(f"✅ Interface {iface} restored to managed mode.")
    except Exception as e:
        print(f"⚠️ Warning: Could not restore {iface} to managed mode.")


# === 3. COMMAND FUNCTIONS (UPDATED) ===

def func_train(csv_file, model_file, scaler_file):
    """Handler for the 'train' command (NOW SUPERVISED)."""
    print(f"Training supervised model from '{csv_file}'...")
    try:
        df = pd.read_csv(csv_file)
    except FileNotFoundError:
        print(f"🛑 Error: File not found: '{csv_file}'")
        return
        
    if 'label' not in df.columns:
        print("🛑 Error: 'label' column not found. Please label it first.")
        return
        
    if df['label'].sum() == 0:
        print("🛑 Error: No anomalies (label=1) found in dataset.")
        print("You must manually label your attack packets in 'my_dataset.csv' before training.")
        return

    # Ensure all feature columns are present
    if not all(col in df.columns for col in FEATURE_COLUMNS):
        print("🛑 Error: Dataset is missing one or more required features.")
        return

    X = df[FEATURE_COLUMNS]
    y = df['label'] # This is our target vector

    # Scale the features
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)

    
    print("Training...")
    model = RandomForestClassifier(random_state=42)
    model.fit(X_scaled, y) 

    joblib.dump(model, model_file) 
    joblib.dump(scaler, scaler_file)
    
    print(f"\n✅ Supervised model saved to '{model_file}'")
    print(f"✅ Scaler saved to '{scaler_file}'")

def func_attack():
    """Handler for the 'attack' command."""
    check_root()
    print("Starting attack simulation...")
    
    my_ip = get_if_addr(conf.iface)
    router_ip = get_router_ip()
    
    print(f"Your IP: {my_ip}")
    print(f"Router IP: {router_ip}")
    
    target = input(f"Enter target IP (default: {router_ip}): ") or router_ip
    
    print("\nSelect attack simulation:")
    print("  [1] Fast Ping (ICMP Flood, 100 packets)")
    print("  [2] TCP SYN Scan (Port 1-1024)")
    choice = input("Enter choice: ")
    
    try:
        if choice == '1':
            print(f"Running Fast Ping against {target}...")
            send(IP(dst=target)/ICMP(), count=100, inter=0.01, verbose=0)
            print("Ping simulation complete.")
        elif choice == '2':
            print(f"Running TCP SYN Scan against {target} (Ports 1-1024)...")
            for port in range(1, 1025):
                packet = IP(dst=target)/TCP(dport=port, flags="S")
                resp = sr1(packet, timeout=0.1, verbose=0)
                if resp and resp.haslayer(TCP) and resp.getlayer(TCP).flags == 0x12: # SYN/ACK
                    print(f"  Port {port} is OPEN")
            print("SYN Scan complete.")
        else:
            print("Invalid choice.")
    except Exception as e:
        print(f"An error occurred: {e}")

def func_monitor(model_file, scaler_file):
    """Handler for the 'monitor' command (uses tshark backend)."""
    check_root()
    
    try:
        model = joblib.load(model_file)
        scaler = joblib.load(scaler_file)
    except FileNotFoundError:
        print(f"🛑 Error: Model/Scaler file not found.")
        print("Did you run the 'train' command first?")
        return

    interfaces = list_interfaces()
    try:
        iface_index = int(input("Enter the number of the interface to monitor: "))
        iface = interfaces[iface_index]
    except (ValueError, IndexError):
        print("Invalid selection.")
        return
        
    process = None 
    try:
        set_monitor_mode(iface)
        
        print(f"\nStarting real-time monitor on '{iface}'...")
        print("This uses 'tshark' as a backend. Press Ctrl+C to stop.")
        
        tshark_command = (
            f"tshark -i {iface} -l "
            "-T fields -e frame.len -e wlan.fc.type_subtype -e radiotap.dbm_antsignal "
            "-E separator=, -E header=n"
        )
        
        process = subprocess.Popen(
            shlex.split(tshark_command),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True
        )

        for line in iter(process.stdout.readline, ''):
            try:
                line = line.strip()
                if not line:
                    continue

                parts = line.split(',')
                
                if len(parts) != 3:
                    continue 

                frame_len = float(parts[0]) if parts[0] else 0.0
                wlan_type = int(parts[1], 16) if parts[1] else 0
                signal_dbm = float(parts[2].split(',')[0]) if parts[2] else -100.0
                
                features = [frame_len, wlan_type, signal_dbm]

                features_reshaped = np.array(features).reshape(1, -1)
                features_scaled = scaler.transform(features_reshaped)
                
                # --- UPDATED PREDICTION LOGIC ---
                # model.predict() now returns [0] (normal) or [1] (anomaly)
                prediction = model.predict(features_reshaped)
                
                if prediction[0] == 1: # Check for '1' (anomaly label)
                    print(f"🚨 ANOMALY DETECTED 🚨: Frame(len={frame_len}, type={hex(wlan_type)}, sig={signal_dbm}dBm)")

            except ValueError:
                continue 
            except KeyboardInterrupt:
                break
        
    except KeyboardInterrupt:
        print("\nStopping monitor.")
    except Exception as e:
        print(f"An error occurred: {e}")
    finally:
        if process and process.poll() is None:
            process.terminate() 
        set_managed_mode(iface)


# === 4. MAIN ARGPARSE LOGIC ===

if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="NetGuard: A CLI Tool for Real-Time Network Anomaly Detection",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__
    )
    subparsers = parser.add_subparsers(dest='command', required=True)
    
    train_parser = subparsers.add_parser('train', help="Train model on the .csv dataset")
    train_parser.add_argument('--csv_in', default='my_dataset.csv', help="Input .csv file (default: my_dataset.csv)")
    train_parser.add_argument('--model_out', default='iforest_model.joblib', help="Output model file (default: iforest_model.joblib)")
    train_parser.add_argument('--scaler_out', default='scaler.joblib', help="Output scaler file (default: scaler.joblib)")
    train_parser.set_defaults(func=lambda args: func_train(args.csv_in, args.model_out, args.scaler_out))

    attack_parser = subparsers.add_parser('attack', help="Simulate a network attack for testing")
    attack_parser.set_defaults(func=lambda args: func_attack())

    mon_parser = subparsers.add_parser('monitor', help="Run the real-time anomaly detection monitor")
    mon_parser.add_argument('--model_in', default='iforest_model.joblib', help="Input model file (default: iforest_model.joblib)")
    mon_parser.add_argument('--scaler_in', default='scaler.joblib', help="Input scaler file (default: scaler.joblib)")
    mon_parser.set_defaults(func=lambda args: func_monitor(args.model_in, args.scaler_in))

    args = parser.parse_args()
    
    if args.command in ['monitor', 'attack']:
        check_root()
    
    if args.command == 'monitor':
        try:
            subprocess.run(['tshark', '-v'], capture_output=True, check=True)
        except (subprocess.CalledProcessError, FileNotFoundError):
            print("🛑 Error: 'tshark' is not found on your system.")
            sys.exit(1)
            
    args.func(args)