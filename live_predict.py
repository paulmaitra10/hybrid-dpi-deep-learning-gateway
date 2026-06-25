import os
import numpy as np
import tensorflow as tf
from tensorflow import keras
from tensorflow.keras import layers

class LivePacketClassifier:
    def __init__(self, weights_path, mean_path, scale_path):
        print("[Gateway] Initializing Deep Learning Security Agent...")
        
        # 1. Manually rebuild the exact same structural network architecture
        self.model = keras.Sequential([
            layers.Input(shape=(8,)),  # Expects our 8 network features
            layers.Dense(64, activation='relu'),
            layers.Dropout(0.3),
            layers.Dense(32, activation='relu'),
            layers.Dropout(0.2),
            layers.Dense(1, activation='sigmoid')
        ])
        
        # 2. Load the raw numerical weights safely into the architecture
        if os.path.exists(weights_path):
            self.model.load_weights(weights_path)
            print("[Gateway] Neural network weights loaded successfully.")
        else:
            raise FileNotFoundError(f"Weights file not found at {weights_path}")
        
        # 3. Load custom scaling matrices computed during Kaggle training
        self.mean = np.load(mean_path)
        self.scale = np.load(scale_path)
        print("[Gateway] Feature scaling constants loaded successfully.")

    def preprocess_features(self, raw_features):
        """Standardizes raw 8-feature arrays to match training distributions."""
        X = np.array(raw_features, dtype=float).reshape(1, -1)
        # Apply standard scaling transformation manually: (X - mean) / scale
        X_scaled = (X - self.mean) / self.scale
        return X_scaled

    def predict(self, raw_features):
        """Runs evaluation inference to classify packet risks."""
        X_scaled = self.preprocess_features(raw_features)
        # Execute forward-propagation pass to generate threat metrics
        probability = self.model.predict(X_scaled, verbose=0)[0][0]
        
        # Threat evaluation threshold mapping
        classification = 1 if probability > 0.5 else 0
        return classification, probability

import socket

def main():
    weights_file = 'model_weights.weights.h5'
    mean_file = 'scaler_mean.npy'
    scale_file = 'scaler_scale.npy'

    if [f for f in [weights_file, mean_file, scale_file] if not os.path.exists(f)]:
        print("❌ Error: Missing artifacts.")
        return

    # Initialize our trained model components
    classifier = LivePacketClassifier(weights_file, mean_file, scale_file)
    
    # Set up a fast UDP Server listening on localhost port 9999
    server_ip = "127.0.0.1"
    server_port = 9999
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((server_ip, server_port))
    
    print(f"\n🚀 [ONLINE] Deep Learning DPI Gateway Listening on UDP://{server_ip}:{server_port}")
    print("Awaiting parsed feature payloads from the C++ DPI core engine...\n")
    
    try:
        while True:
            # Read streaming data passing through the socket
            data, addr = sock.recvfrom(1024)
            payload = data.decode('utf-8').strip()
            
            try:
                # Expecting incoming string format: "src_port,dst_port,protocol,tot_fwd,tot_bwd,fwd_max,bwd_max,fwd_min"
                packet_features = [float(x) for x in payload.split(',')]
                
                if len(packet_features) == 8:
                    label, confidence = classifier.predict(packet_features)
                    
                    if label == 1:
                        print(f"🚨 [MALICIOUS - {confidence*100:.1f}%] Threat Alert! Features: {packet_features}")
                    else:
                        print(f"✅ [BENIGN - {confidence*100:.1f}%] Verified Safe. Features: {packet_features}")
            except Exception as e:
                print(f"⚠️ Error parsing incoming UDP frame stream: {e}")
                
    except KeyboardInterrupt:
        print("\nStopping Deep Learning Gateway Security Agent. Operational shutdown complete.")
    finally:
        sock.close()

if __name__ == '__main__':
    main()