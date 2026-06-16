import socket
import struct
import random
import time
from datetime import datetime
import threading

class PacketSniffer:
    def __init__(self):
        self.socket = None
        self.is_sniffing = False
        self.use_simulation = False
        
    def start_sniffing(self, callback):
        """Start capturing network packets"""
        # First try to use simulation (easier for testing)
        self.use_simulation = True  # Set to False to use real sniffing
        self.is_sniffing = True
        
        if self.use_simulation:
            self._simulate_packets(callback)
        else:
            self._real_sniffing(callback)
    
    def _real_sniffing(self, callback):
        """Real packet sniffing using raw sockets"""
        try:
            # Create raw socket (requires admin/root privileges)
            self.socket = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
            self.socket.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
            self.socket.bind(('0.0.0.0', 0))
            
            # Enable promiscuous mode (Windows)
            try:
                self.socket.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
            except AttributeError:
                pass  # Linux/Mac use different method
            
            while self.is_sniffing:
                try:
                    # Receive packet
                    packet_data, addr = self.socket.recvfrom(65535)
                    
                    # Parse IP header (first 20 bytes)
                    if len(packet_data) < 20:
                        continue
                    
                    ip_header = packet_data[0:20]
                    iph = struct.unpack('!BBHHHBBH4s4s', ip_header)
                    
                    version_ihl = iph[0]
                    ihl = (version_ihl & 0xF) * 4
                    
                    protocol = iph[6]
                    src_ip = socket.inet_ntoa(iph[8])
                    dst_ip = socket.inet_ntoa(iph[9])
                    
                    # Map protocol number to name
                    protocol_map = {1: 'ICMP', 6: 'TCP', 17: 'UDP'}
                    protocol_name = protocol_map.get(protocol, 'OTHER')
                    
                    packet_size = len(packet_data)
                    
                    # Initialize packet info
                    packet_info = {
                        'timestamp': datetime.now().strftime('%H:%M:%S.%f')[:-3],
                        'src_ip': src_ip,
                        'dst_ip': dst_ip,
                        'protocol': protocol_name,
                        'packet_size': packet_size,
                        'src_port': None,
                        'dst_port': None
                    }
                    
                    # Parse TCP/UDP ports
                    if protocol_name in ['TCP', 'UDP'] and len(packet_data) >= ihl + 8:
                        transport_header = packet_data[ihl:ihl+8]
                        src_port, dst_port = struct.unpack('!HH', transport_header[:4])
                        packet_info['src_port'] = src_port
                        packet_info['dst_port'] = dst_port
                    
                    if callback:
                        callback(packet_info)
                        
                except Exception as e:
                    if self.is_sniffing:
                        continue
                        
        except PermissionError:
            print("\n⚠️  Permission denied! Switching to simulation mode...")
            print("   For real packet sniffing, run with: sudo python app.py\n")
            self._simulate_packets(callback)
        except Exception as e:
            print(f"Error in sniffing: {e}")
            self._simulate_packets(callback)
        finally:
            self.stop_sniffing()
    
    def _simulate_packets(self, callback):
        """Generate simulated network packets (for testing without admin rights)"""
        # Common IP addresses for simulation
        src_networks = [
            '192.168.1.', '10.0.0.', '172.16.0.', '192.168.0.'
        ]
        
        dst_addresses = [
            '8.8.8.8', '8.8.4.4', '1.1.1.1', '208.67.222.222',
            '31.13.79.246', '142.250.185.46', '151.101.65.140',
            '13.107.21.200', '204.79.197.200', '23.45.66.43'
        ]
        
        ports = [80, 443, 53, 22, 3306, 8080, 25, 110, 143, 993, 995, 3389]
        protocols = ['TCP', 'UDP', 'ICMP']
        
        # Weighted probabilities for more realistic simulation
        protocol_weights = [0.6, 0.3, 0.1]  # 60% TCP, 30% UDP, 10% ICMP
        
        packet_count = 0
        
        while self.is_sniffing:
            # Generate realistic packet
            protocol = random.choices(protocols, weights=protocol_weights)[0]
            
            # Generate source IP
            src_network = random.choice(src_networks)
            src_ip = f"{src_network}{random.randint(1, 254)}"
            
            # Generate destination IP
            dst_ip = random.choice(dst_addresses)
            
            # Generate ports based on protocol
            src_port = random.randint(1024, 65535) if protocol != 'ICMP' else None
            dst_port = random.choice(ports) if protocol != 'ICMP' else None
            
            # Generate packet size (realistic distribution)
            if protocol == 'TCP':
                packet_size = random.choices([64, 512, 1500, 64], weights=[0.3, 0.4, 0.2, 0.1])[0]
            elif protocol == 'UDP':
                packet_size = random.choice([64, 256, 512, 1024])
            else:  # ICMP
                packet_size = random.choice([64, 128])
            
            # Add some random variation
            packet_size += random.randint(-10, 10)
            packet_size = max(40, packet_size)
            
            packet_info = {
                'timestamp': datetime.now().strftime('%H:%M:%S.%f')[:-3],
                'src_ip': src_ip,
                'dst_ip': dst_ip,
                'protocol': protocol,
                'packet_size': packet_size,
                'src_port': src_port,
                'dst_port': dst_port
            }
            
            if callback:
                callback(packet_info)
            
            # Control packet generation rate (100-500 packets per second)
            time.sleep(random.uniform(0.002, 0.01))
            packet_count += 1
            
            # Reset packet counter periodically
            if packet_count > 10000:
                packet_count = 0
    
    def stop_sniffing(self):
        """Stop packet capturing"""
        self.is_sniffing = False
        if self.socket:
            try:
                # Disable promiscuous mode
                try:
                    self.socket.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
                except:
                    pass
                self.socket.close()
            except:
                pass