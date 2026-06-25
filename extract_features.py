import struct
import csv

def extract_features_from_pcap(pcap_filename, csv_filename):
    with open(pcap_filename, 'rb') as f:
        # 1. Read Global PCAP Header (24 bytes)
        global_header = f.read(24)
        if len(global_header) < 24:
            print("Invalid PCAP file.")
            return
        
        # Unpack global header to check magic number (determines endianness)
        magic, = struct.unpack('<I', global_header[:4])
        endian = '<' if magic == 0xa1b2c3d4 else '>'
        
        # Prepare CSV Writer
        csv_file = open(csv_filename, 'w', newline='')
        writer = csv.writer(csv_file)
        # Define our feature column layout
        writer.writerow(['src_port', 'dst_port', 'payload_len', 'protocol', 'tcp_flags', 'label'])
        
        packet_count = 0
        
        # 2. Loop through every packet body
        while True:
            # Read Packet Header (16 bytes)
            pkt_header = f.read(16)
            if len(pkt_header) < 16:
                break # Reached end of file
                
            ts_sec, ts_usec, incl_len, orig_len = struct.unpack(f'{endian}IIII', pkt_header)
            packet_data = f.read(incl_len)
            
            # Minimum length check for basic Ethernet + IP headers (14 + 20 = 34 bytes)
            if len(packet_data) < 34:
                continue
                
            # Parse Ethernet Layer (Skip 14 bytes)
            ethertype, = struct.unpack('>H', packet_data[12:14])
            if ethertype != 0x0800: # We only care about IPv4 traffic
                continue
                
            # Parse IPv4 Layer (Starts at byte index 14)
            ip_start = 14
            version_ihl = packet_data[ip_start]
            ihl = (version_ihl & 0x0F) * 4 # Header Length
            
            # Extract Protocol (TCP = 6, UDP = 17)
            protocol = packet_data[ip_start + 9]
            
            # Reconstruct IP strings to track malicious target labels
            src_ip = ".".join(str(b) for b in packet_data[ip_start+12:ip_start+16])
            
            # Default fallback initializations
            src_port = 0
            dst_port = 0
            tcp_flags = 0
            payload_len = incl_len - (14 + ihl)
            
            # Parse Transport Layer
            transport_start = ip_start + ihl
            
            if protocol == 6: # TCP Protocol parsing
                if len(packet_data) >= transport_start + 20:
                    src_port, dst_port, _, _, _, flags = struct.unpack('>HHIIBB', packet_data[transport_start:transport_start+14])
                    tcp_flags = flags
            elif protocol == 17: # UDP Protocol parsing
                if len(packet_data) >= transport_start + 8:
                    src_port, dst_port = struct.unpack('>HH', packet_data[transport_start:transport_start+4])
            
            # Rule-based synthetic Ground-Truth Labeling for Deep Learning target training:
            # Label 1 = Anomaly / Cyber Attack (Traffic from blocked IP or massive out-of-bounds frame payloads)
            if src_ip == '192.168.1.50' or payload_len > 1500:
                label = 1 
            else:
                label = 0 # Safe/Normal Traffic
                
            writer.writerow([src_port, dst_port, payload_len, protocol, tcp_flags, label])
            packet_count += 1
            
        csv_file.close()
        print(f"Feature Extraction Completed! Processed {packet_count} packets into '{csv_filename}'.")

if __name__ == '__main__':
    extract_features_from_pcap('test_dpi.pcap', 'dataset.csv')