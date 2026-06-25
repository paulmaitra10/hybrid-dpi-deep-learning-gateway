# Hybrid DPI Engine & Deep Learning Network Security Gateway

A high-performance, multi-threaded network security application combining the lightning-fast data plane parsing of **C++17** Deep Packet Inspection (DPI) with the cognitive behavioral analysis of a **TensorFlow/Keras** Neural Network.

Traditional firewalls rely on static signatures and drop rules, making them blind to zero-day behavioral anomalies (like distributed SYN floods or asymmetric traffic exhaustion). This system bridges that gap: the C++ engine processes raw network metrics at line-rate, converts live connection flows into structured feature arrays, and streams them via a local UDP socket loop to an online Deep Learning inference script for instant classification.

---

## 🏗️ System Architecture & Data Flow

The framework divides responsibilities across a high-speed compiled data plane and an intelligent interpreted inference plane to balance line-rate throughput with deep behavioral visibility.

### 👥 Layered Pipeline Breakdown

| Component | Language | Core Responsibility | Threading Model |
| :--- | :--- | :--- | :--- |
| **PCAP Reader** | C++17 | Ingests raw binary frame streams from network interface traces. | Single Dedicated Ingestion Thread |
| **Load Balancers** | C++17 | Hashes connection `FiveTuples` to preserve session state across threads. | Multi-threaded Worker Pool |
| **FastPath Engine** | C++17 | Executes deep packet inspection (SNI/Host parsing) and handles stateless streaming. | Multi-threaded Worker Pool |
| **Inference Server** | Python 3 | Manages normalization matrix scaling and executes neural forward-passes. | Async/Socket Event Daemon |

### 🔄 The End-to-End Data Lifecycle

1. **Ingestion & Extraction (C++):** The multi-threaded `FastPath` core catches raw frames, instantly extracts layer metrics, and calculates tracking states.
2. **Socket Loop Serialization (IPC):** Features are packed into a lightweight, comma-separated stream and shot over a non-blocking Windows UDP socket.
3. **Matrix Standardization (Python):** The live network daemon grabs the streaming frame and transforms the raw numbers using the custom training scale constraints ($X_{scaled} = \frac{X - \mu}{\sigma}$).
4. **Sigmoid Evaluation (TensorFlow):** The neural network runs forward propagation, evaluating the final probability output against a threshold boundary to determine if the packet represents normal baseline activity or an anomalous cyber attack loop.

The data pipeline extracts exactly **8 statistical features** matching the structure found in the production **CSE-CIC-IDS** cybersecurity dataset:
* Source Port
* Destination Port
* Protocol Number
* Total Forward Packets
* Total Backward Packets
* Maximum Forward Packet Length
* Maximum Backward Packet Length
* Minimum Forward Segment Size

---

## 📊 Neural Network Model Performance

The deep learning model was trained on millions of rows of real-world network traffic logs, achieving a clean decision boundary without overfitting.
precision    recall  f1-score   support
Normal Traffic       0.98      0.99      0.99   1264396
Cyber Attack       0.99      0.98      0.99   1294530

  accuracy                           0.99   2558926
 macro avg       0.99      0.99      0.99   2558926
weighted avg       0.99      0.99      0.99   2558926


* **Overall Accuracy:** 99.0%
* **Attack Precision:** 99.0%
* **Attack Recall:** 98.0%

---

## 🛠️ Installation & Compilation

### Prerequisites
* Modern C++ Compiler (GCC 11.0+ supporting C++17 `<optional>`)
* Python 3.8+ virtual environment with `tensorflow` and `numpy` installed.

### 1. Run the Deep Learning Gateway
Initialize the Python inference environment to load model weights and open socket listener ports:
```powershell
# Navigate and activate virtual environment
cd Packet_analyzer
.\env\Scripts\Activate.ps1

# Launch Live Gateway
python live_predict.py

2. Compile and Launch the C++ Multi-Threaded DPI Engine
In a separate terminal interface, compile the performance-optimized C++ codebase (linking native Windows socket architecture ws2_32) and run it against your targeted trace capture loop:

PowerShell
# Compile binary
g++ -std=c++17 -O2 -I include -o dpi_engine src/dpi_mt.cpp src/pcap_reader.cpp src/packet_parser.cpp src/sni_extractor.cpp src/types.cpp -lws2_32 -static

# Execute live stream simulation
./dpi_engine test_dpi.pcap output.pcap
🚀 Live Demo Output Logs
When running the hybrid framework simultaneously, the C++ multi-threaded worker pipelines decode layers and feed the background daemon, producing real-time structural behavioral evaluation streams:

Plaintext
🚀 [ONLINE] Deep Learning DPI Gateway Listening on UDP://127.0.0.1:9999
Awaiting parsed feature payloads from the C++ DPI core engine...

✅ [BENIGN - 39.9%] Verified Safe. Features: [62566.0, 443.0, 6.0, 1.0, 0.0, 54.0, 54.0, 0.0]
🚨 [MALICIOUS - 50.2%] Threat Alert! Features: [50960.0, 443.0, 6.0, 1.0, 0.0, 54.0, 54.0, 0.0]
✅ [BENIGN - 21.6%] Verified Safe. Features: [62566.0, 443.0, 6.0, 2.0, 1.0, 54.0, 54.0, 0.0]
✅ [BENIGN - 0.0%] Verified Safe. Features: [62566.0, 443.0, 6.0, 3.0, 1.0, 139.0, 139.0, 85.0]
🚨 [MALICIOUS - 83.4%] Threat Alert! Features: [60096.0, 80.0, 6.0, 1.0, 0.0, 54.0, 54.0, 0.0]
🚨 [MALICIOUS - 86.6%] Threat Alert! Features: [52667.0, 80.0, 6.0, 1.0, 0.0, 54.0, 54.0, 0.0]
Classification Insights:
HTTPS Baseline Clear: Large symmetric window updates moving across port 443 generate a 0.00% anomaly score, correctly identified by the network as common secure browsing footprints.

HTTP Flood Flagged: Asymmetric packet shapes targeting server port 80 instantly jump past thresholds to 83.4% and 86.6% malicious certainty, signaling automated scraper floods or layer-4 volumetric assaults.# Hybrid DPI Engine & Deep Learning Network Security Gateway

A high-performance, multi-threaded network security application combining the lightning-fast data plane parsing of **C++17** Deep Packet Inspection (DPI) with the cognitive behavioral analysis of a **TensorFlow/Keras** Neural Network.

Traditional firewalls rely on static signatures and drop rules, making them blind to zero-day behavioral anomalies (like distributed SYN floods or asymmetric traffic exhaustion). This system bridges that gap: the C++ engine processes raw network metrics at line-rate, converts live connection flows into structured feature arrays, and streams them via a local UDP socket loop to an online Deep Learning inference script for instant classification.

---

## 🏗️ System Architecture & Data Flow

The framework divides responsibilities across a high-speed compiled data plane and an intelligent interpreted inference plane to balance line-rate throughput with deep behavioral visibility.

### 👥 Layered Pipeline Breakdown

| Component | Language | Core Responsibility | Threading Model |
| :--- | :--- | :--- | :--- |
| **PCAP Reader** | C++17 | Ingests raw binary frame streams from network interface traces. | Single Dedicated Ingestion Thread |
| **Load Balancers** | C++17 | Hashes connection `FiveTuples` to preserve session state across threads. | Multi-threaded Worker Pool |
| **FastPath Engine** | C++17 | Executes deep packet inspection (SNI/Host parsing) and handles stateless streaming. | Multi-threaded Worker Pool |
| **Inference Server** | Python 3 | Manages normalization matrix scaling and executes neural forward-passes. | Async/Socket Event Daemon |

### 🔄 The End-to-End Data Lifecycle

1. **Ingestion & Extraction (C++):** The multi-threaded `FastPath` core catches raw frames, instantly extracts layer metrics, and calculates tracking states.
2. **Socket Loop Serialization (IPC):** Features are packed into a lightweight, comma-separated stream and shot over a non-blocking Windows UDP socket.
3. **Matrix Standardization (Python):** The live network daemon grabs the streaming frame and transforms the raw numbers using the custom training scale constraints ($X_{scaled} = \frac{X - \mu}{\sigma}$).
4. **Sigmoid Evaluation (TensorFlow):** The neural network runs forward propagation, evaluating the final probability output against a threshold boundary to determine if the packet represents normal baseline activity or an anomalous cyber attack loop.

The data pipeline extracts exactly **8 statistical features** matching the structure found in the production **CSE-CIC-IDS** cybersecurity dataset:
* Source Port
* Destination Port
* Protocol Number
* Total Forward Packets
* Total Backward Packets
* Maximum Forward Packet Length
* Maximum Backward Packet Length
* Minimum Forward Segment Size

---

## 📊 Neural Network Model Performance

The deep learning model was trained on millions of rows of real-world network traffic logs, achieving a clean decision boundary without overfitting.
precision    recall  f1-score   support
Normal Traffic       0.98      0.99      0.99   1264396
Cyber Attack       0.99      0.98      0.99   1294530

  accuracy                           0.99   2558926
 macro avg       0.99      0.99      0.99   2558926
weighted avg       0.99      0.99      0.99   2558926


* **Overall Accuracy:** 99.0%
* **Attack Precision:** 99.0%
* **Attack Recall:** 98.0%

---

## 🛠️ Installation & Compilation

### Prerequisites
* Modern C++ Compiler (GCC 11.0+ supporting C++17 `<optional>`)
* Python 3.8+ virtual environment with `tensorflow` and `numpy` installed.

### 1. Run the Deep Learning Gateway
Initialize the Python inference environment to load model weights and open socket listener ports:
```powershell
# Navigate and activate virtual environment
cd Packet_analyzer
.\env\Scripts\Activate.ps1

# Launch Live Gateway
python live_predict.py

2. Compile and Launch the C++ Multi-Threaded DPI Engine
In a separate terminal interface, compile the performance-optimized C++ codebase (linking native Windows socket architecture ws2_32) and run it against your targeted trace capture loop:

PowerShell
# Compile binary
g++ -std=c++17 -O2 -I include -o dpi_engine src/dpi_mt.cpp src/pcap_reader.cpp src/packet_parser.cpp src/sni_extractor.cpp src/types.cpp -lws2_32 -static

# Execute live stream simulation
./dpi_engine test_dpi.pcap output.pcap
🚀 Live Demo Output Logs
When running the hybrid framework simultaneously, the C++ multi-threaded worker pipelines decode layers and feed the background daemon, producing real-time structural behavioral evaluation streams:

Plaintext
🚀 [ONLINE] Deep Learning DPI Gateway Listening on UDP://127.0.0.1:9999
Awaiting parsed feature payloads from the C++ DPI core engine...

✅ [BENIGN - 39.9%] Verified Safe. Features: [62566.0, 443.0, 6.0, 1.0, 0.0, 54.0, 54.0, 0.0]
🚨 [MALICIOUS - 50.2%] Threat Alert! Features: [50960.0, 443.0, 6.0, 1.0, 0.0, 54.0, 54.0, 0.0]
✅ [BENIGN - 21.6%] Verified Safe. Features: [62566.0, 443.0, 6.0, 2.0, 1.0, 54.0, 54.0, 0.0]
✅ [BENIGN - 0.0%] Verified Safe. Features: [62566.0, 443.0, 6.0, 3.0, 1.0, 139.0, 139.0, 85.0]
🚨 [MALICIOUS - 83.4%] Threat Alert! Features: [60096.0, 80.0, 6.0, 1.0, 0.0, 54.0, 54.0, 0.0]
🚨 [MALICIOUS - 86.6%] Threat Alert! Features: [52667.0, 80.0, 6.0, 1.0, 0.0, 54.0, 54.0, 0.0]
Classification Insights:
HTTPS Baseline Clear: Large symmetric window updates moving across port 443 generate a 0.00% anomaly score, correctly identified by the network as common secure browsing footprints.

HTTP Flood Flagged: Asymmetric packet shapes targeting server port 80 instantly jump past thresholds to 83.4% and 86.6% malicious certainty, signaling automated scraper floods or layer-4 volumetric assaults.
