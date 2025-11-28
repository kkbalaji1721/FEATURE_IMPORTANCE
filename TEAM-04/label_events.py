import pandas as pd
import chromadb
from chromadb.config import Settings
import json
import os
import re

# MITRE ATT&CK technique mapping (simplified)
ATTACK_PATTERNS = {
    'T1059.003': { # Command and Scripting Interpreter: Windows Command Shell
        'name': 'Command and Scripting Interpreter: Windows Command Shell',
        'patterns': ['cmd.exe', 'powershell.exe'],
        'keywords': ['whoami', 'ipconfig', 'net user', 'net group']
    },
    'T1082': { # System Information Discovery
        'name': 'System Information Discovery',
        'patterns': ['systeminfo', 'wmic'],
        'keywords': ['computersystem', 'os get']
    },
    'T1083': { # File and Directory Discovery
        'name': 'File and Directory Discovery',
        'patterns': ['dir', 'tree'],
        'keywords': ['/s', '/b', 'recurse']
    },
    'T1016': { # System Network Configuration Discovery
        'name': 'System Network Configuration Discovery',
        'patterns': ['ipconfig', 'nslookup', 'netstat'],
        'keywords': ['all', 'ano']
    },
    'T1033': { # System Owner/User Discovery
        'name': 'System Owner/User Discovery',
        'patterns': ['whoami', 'query user', 'quser'],
        'keywords': []
    }
}

def detect_attack_technique(command_line, image_name):
    """Detect MITRE ATT&CK technique based on command"""
    if not isinstance(command_line, str) or not command_line:
        return None, None
        
    command_lower = command_line.lower()
    image_lower = image_name.lower() if isinstance(image_name, str) else ''
    
    for technique_id, technique_info in ATTACK_PATTERNS.items():
        # Check if image or command line matches known patterns
        image_match = any(p in image_lower for p in technique_info['patterns'])
        cmd_match = any(p in command_lower for p in technique_info['patterns'])
        
        if image_match or cmd_match:
            if technique_info['keywords']:
                # Check for specific keywords if required
                if any(keyword in command_lower for keyword in technique_info['keywords']):
                    return technique_id, technique_info['name']
            else:
                # No specific keywords required
                return technique_id, technique_info['name']

    return None, None

def label_dataset(output_csv):
    """Label preprocessed events with malicious patterns"""
    print("Loading preprocessed dataset...")
    # Load the main preprocessed dataset which contains both benign and simulated malicious activity
    all_events = pd.read_csv(r"C:\CTI_Pipeline\logs\preprocessed_events.csv")
    all_events = all_events.fillna('') # Handle NaN/empty strings

    # Initialize label columns
    all_events['label'] = 'benign'
    all_events['mitre_technique'] = ''
    all_events['mitre_tactic'] = '' 

    # Detect and label malicious patterns
    print("Detecting malicious patterns...")
    for idx, row in all_events.iterrows():
        technique_id, technique_name = detect_attack_technique(
            row['command_line_cleaned'],
            row['image_name']
        )
        
        if technique_id:
            all_events.at[idx, 'label'] = 'malicious'
            all_events.at[idx, 'mitre_technique'] = technique_id
            all_events.at[idx, 'mitre_tactic'] = technique_name

    # Statistics
    label_counts = all_events['label'].value_counts()
    print("\nLabeling Summary:")
    print(f"Benign: {label_counts.get('benign', 0)}")
    print(f"Malicious: {label_counts.get('malicious', 0)}")
    
    if 'malicious' in label_counts:
        print("\nMITRE ATT&CK Techniques Detected:")
        technique_counts = all_events[all_events['label'] == 'malicious']['mitre_technique'].value_counts()
        for tech, count in technique_counts.items():
            print(f"{tech}: {count} events")

    # Save labeled dataset
    all_events.to_csv(output_csv, index=False)
    print(f"\nSaved labeled dataset to: {output_csv}")
    return all_events

def update_vectordb_labels(labeled_df):
    """Update ChromaDB with labels"""
    print("\nUpdating vector database with labels...")
    
    client = chromadb.PersistentClient(
        path=r"C:\CTI_Pipeline\vectordb",
        settings=Settings(anonymized_telemetry=False)
    )
    
    try:
        collection = client.get_collection("sysmon_events")
    except Exception as e:
        print(f"Error getting collection: {e}. Ensure setup_vectordb.py ran successfully.")
        return

    # Update in batches
    batch_size = 1000 # Use 1000 or less
    num_updates = 0
    
    for i in range(0, len(labeled_df), batch_size):
        batch = labeled_df.iloc[i:i + batch_size]
        # IDs must match the format used in setup_vectordb.py
        ids = [f"event_{i+j}" for j in range(len(batch))] 
        
        # Prepare metadata for update
        update_metadatas = []
        for _, row in batch.iterrows():
            meta = {
                'event_id': str(row['event_id']),
                'timestamp': str(row['timestamp']),
                'image_name': str(row['image_name']) if pd.notna(row['image_name']) else '',
                'label': row['label'],
                'mitre_technique': row['mitre_technique'] if pd.notna(row['mitre_technique']) else '',
                'mitre_tactic': row['mitre_tactic'] if pd.notna(row['mitre_tactic']) else ''
            }
            update_metadatas.append(meta)

        try:
            # ChromaDB update requires lists of metadata dicts and IDs
            collection.update(
                ids=ids,
                metadatas=update_metadatas
            )
            num_updates += len(ids)
        except Exception as e:
            # print(f"Batch update failed: {e}") # Debugging
            pass # Skip if event ID not found
        
    print(f"Updated {num_updates} records in the vector database with labels.")

if __name__ == "__main__":
    # Ensure required files are present (simulated benign/malicious logs are for conceptual labeling, not strictly required for the function below, but good practice)
    # The actual labeling logic in this simplified script uses the single preprocessed_events.csv.
    
    labeled_df = label_dataset(
        output_csv=r"C:\CTI_Pipeline\logs\labeled_events.csv"
    )
    
    # Update vector database
    update_vectordb_labels(labeled_df)
