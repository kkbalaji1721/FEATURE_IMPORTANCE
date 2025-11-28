import chromadb
from chromadb.config import Settings
import pandas as pd
import numpy as np
import os

def initialize_chromadb(persist_directory="C:\\CTI_Pipeline\\vectordb"):
    """Initialize ChromaDB client"""
    print("Initializing ChromaDB...")
    client = chromadb.PersistentClient(
        path=persist_directory,
        settings=Settings(
            anonymized_telemetry=False,
            allow_reset=True
        )
    )
    return client

def create_collection(client, collection_name="sysmon_events"):
    """Create or get collection, resetting it if it exists"""
    print(f"Creating collection: {collection_name}")
    try:
        client.delete_collection(name=collection_name)
        print("Existing collection deleted.")
    except:
        pass
        
    collection = client.create_collection(
        name=collection_name,
        metadata={"description": "SYSMON events with embeddings"}
    )
    return collection

def batch_insert_vectors(collection, embeddings, metadata_df, batch_size=1000):
    """Insert vectors in batches"""
    num_vectors = len(embeddings)
    print(f"Inserting {num_vectors} vectors in batches of {batch_size}...")
    
    total_batches = (num_vectors + batch_size - 1) // batch_size
    
    for i in range(0, num_vectors, batch_size):
        batch_end = min(i + batch_size, num_vectors)
        batch_num = i // batch_size + 1
        print(f"Processing batch {batch_num}/{total_batches}...")
        
        # Prepare batch data
        batch_embeddings = embeddings[i:batch_end].tolist()
        batch_metadata = metadata_df.iloc[i:batch_end]
        
        # Create IDs
        # Start IDs from the current index (i) for correct mapping
        ids = [f"event_{i+j}" for j in range(len(batch_embeddings))]
        
        # Create metadata dicts
        metadatas = []
        documents = []
        for _, row in batch_metadata.iterrows():
            meta = {
                'event_id': str(row['event_id']),
                'timestamp': str(row['timestamp']),
                'image_name': str(row['image_name']) if pd.notna(row['image_name']) else '',
                'label': 'unlabeled' # Placeholder
            }
            metadatas.append(meta)
            
            # Text representation for search (document field)
            doc_text = f"{row['image_name']} {row['command_line_cleaned']}"
            documents.append(doc_text)

        # Insert batch
        collection.add(
            ids=ids,
            embeddings=batch_embeddings,
            metadatas=metadatas,
            documents=documents
        )

    print(f"Inserted {collection.count()} vectors successfully")

def create_index(collection):
    """Verify index creation"""
    count = collection.count()
    print(f"Collection contains {count} vectors")
    print(f"Index ready for similarity search")

if __name__ == "__main__":
    
    # Load embeddings and metadata
    embeddings_path = r"C:\CTI_Pipeline\embeddings\event_embeddings.npy"
    metadata_path = r"C:\CTI_Pipeline\embeddings\event_metadata.csv"

    if not os.path.exists(embeddings_path) or not os.path.exists(metadata_path):
        print("ERROR: Embeddings or metadata files not found. Ensure 'generate_embeddings.py' ran successfully.")
        exit(1)

    embeddings = np.load(embeddings_path)
    metadata_df = pd.read_csv(metadata_path)
    print(f"Loaded {len(embeddings)} embeddings")

    # Initialize ChromaDB
    client = initialize_chromadb()
    
    # Create collection
    collection = create_collection(client)
    
    # Insert vectors
    batch_insert_vectors(collection, embeddings, metadata_df)
    
    # Verify index
    create_index(collection)
    
    # Test query
    print("\n=== Testing Similarity Search ===")
    if embeddings.shape[0] > 0:
        results = collection.query(
            query_embeddings=[embeddings[0].tolist()],
            n_results=5
        )
        print("Top 5 similar events:")
        for i, (doc, meta) in enumerate(zip(results['documents'][0], results['metadatas'][0])):
            print(f"{i+1}. Event ID: {meta['event_id']}, Image: {meta['image_name']}, Doc: {doc[:50]}...")
    else:
        print("No vectors to query.")
