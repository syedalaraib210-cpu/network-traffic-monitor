from flask import Flask, render_template, request, jsonify
from flask_socketio import SocketIO, emit
from packet_sniffer import PacketSniffer
import threading
import json
from datetime import datetime
import os

app = Flask(__name__)
app.config['SECRET_KEY'] = 'network-monitoring-secret-key-2024'
socketio = SocketIO(app, cors_allowed_origins="*")

# Global variables
packet_sniffer = None
sniffer_thread = None
is_monitoring = False
packets_data = []
packet_counter = 0

# Service mapping based on ports
SERVICE_MAP = {
    80: 'HTTP Web',
    443: 'HTTPS Secure',
    53: 'DNS',
    22: 'SSH Remote',
    21: 'FTP',
    25: 'SMTP Email',
    3306: 'MySQL Database',
    5432: 'PostgreSQL',
    27017: 'MongoDB',
    6379: 'Redis Cache',
    8080: 'HTTP-Alt Proxy',
    3389: 'RDP Remote Desktop',
    23: 'Telnet',
    161: 'SNMP Network Management',
    123: 'NTP Time Sync',
    445: 'SMB File Sharing',
    514: 'Syslog',
    1080: 'SOCKS Proxy',
    3128: 'HTTP Proxy',
    5900: 'VNC Remote Access',
    143: 'IMAP Email',
    110: 'POP3 Email',
    995: 'POP3 Secure',
    993: 'IMAP Secure',
    465: 'SMTPS',
    587: 'SMTP Submission',
    8443: 'HTPS-Alt',
    8000: 'HTTP-Alt',
    27017: 'MongoDB',
    11211: 'Memcached',
    9200: 'Elasticsearch',
    5601: 'Kibana',
    9092: 'Kafka',
    5432: 'PostgreSQL',
    1521: 'Oracle DB',
    1433: 'SQL Server'
}

def get_service(port):
    """Map port number to service name"""
    if port is None:
        return 'N/A'
    return SERVICE_MAP.get(port, f'Port {port}')

@app.route('/')
def index():
    """Serve the main page"""
    return render_template('index.html')

@app.route('/api/stats')
def get_stats():
    """Get current statistics"""
    global packets_data, packet_counter
    
    if not packets_data:
        return jsonify({
            'total_packets': 0,
            'protocol_stats': {'TCP': 0, 'UDP': 0, 'ICMP': 0},
            'avg_packet_size': 0,
            'min_packet_size': 0,
            'max_packet_size': 0,
            'top_sources': [],
            'top_destinations': []
        })
    
    # Calculate protocol statistics
    protocol_stats = {'TCP': 0, 'UDP': 0, 'ICMP': 0}
    packet_sizes = []
    
    for packet in packets_data:
        protocol = packet.get('protocol', '')
        if protocol in protocol_stats:
            protocol_stats[protocol] += 1
        size = packet.get('packet_size', 0)
        if size > 0:
            packet_sizes.append(size)
    
    # Get top source and destination IPs
    source_counts = {}
    dest_counts = {}
    
    for packet in packets_data:
        src = packet.get('src_ip', 'Unknown')
        dst = packet.get('dst_ip', 'Unknown')
        source_counts[src] = source_counts.get(src, 0) + 1
        dest_counts[dst] = dest_counts.get(dst, 0) + 1
    
    top_sources = sorted(source_counts.items(), key=lambda x: x[1], reverse=True)[:10]
    top_destinations = sorted(dest_counts.items(), key=lambda x: x[1], reverse=True)[:10]
    
    avg_size = sum(packet_sizes) / len(packet_sizes) if packet_sizes else 0
    min_size = min(packet_sizes) if packet_sizes else 0
    max_size = max(packet_sizes) if packet_sizes else 0
    
    return jsonify({
        'total_packets': packet_counter,
        'protocol_stats': protocol_stats,
        'avg_packet_size': round(avg_size, 2),
        'min_packet_size': min_size,
        'max_packet_size': max_size,
        'top_sources': [{'ip': ip, 'count': count} for ip, count in top_sources],
        'top_destinations': [{'ip': ip, 'count': count} for ip, count in top_destinations]
    })

@app.route('/api/packets')
def get_packets():
    """Get filtered packets"""
    global packets_data
    
    protocol_filter = request.args.get('protocol', 'all')
    src_filter = request.args.get('src_ip', '').strip()
    dst_filter = request.args.get('dst_ip', '').strip()
    limit = int(request.args.get('limit', 100))
    
    filtered_packets = packets_data.copy()
    
    if protocol_filter and protocol_filter != 'all':
        filtered_packets = [p for p in filtered_packets if p.get('protocol') == protocol_filter]
    
    if src_filter:
        filtered_packets = [p for p in filtered_packets if src_filter in p.get('src_ip', '')]
    
    if dst_filter:
        filtered_packets = [p for p in filtered_packets if dst_filter in p.get('dst_ip', '')]
    
    # Return only the latest packets
    filtered_packets = filtered_packets[-limit:]
    
    # Add service information
    for packet in filtered_packets:
        packet['service'] = get_service(packet.get('dst_port'))
    
    return jsonify(filtered_packets)

@app.route('/api/clear')
def clear_packets():
    """Clear all packet data"""
    global packets_data, packet_counter
    packets_data = []
    packet_counter = 0
    return jsonify({'status': 'success', 'message': 'All logs cleared'})

@app.route('/api/export')
def export_logs():
    """Export packet logs as JSON"""
    global packets_data
    return jsonify({
        'export_date': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        'total_packets': len(packets_data),
        'packets': packets_data
    })

@socketio.on('start_monitoring')
def start_monitoring():
    """Start packet sniffing"""
    global packet_sniffer, is_monitoring, sniffer_thread
    
    if not is_monitoring:
        is_monitoring = True
        packet_sniffer = PacketSniffer()
        
        def sniff_callback(packet_info):
            """Callback for each captured packet"""
            global packets_data, packet_counter
            
            if packet_info:
                packets_data.append(packet_info)
                packet_counter += 1
                
                # Keep only last 2000 packets to manage memory
                if len(packets_data) > 2000:
                    packets_data.pop(0)
                
                # Emit to all connected clients
                socketio.emit('new_packet', packet_info)
        
        # Start sniffing in a separate thread
        sniffer_thread = threading.Thread(
            target=packet_sniffer.start_sniffing,
            args=(sniff_callback,),
            daemon=True
        )
        sniffer_thread.start()
        
        emit('monitoring_status', {'status': 'started', 'message': 'Monitoring started'})

@socketio.on('stop_monitoring')
def stop_monitoring():
    """Stop packet sniffing"""
    global is_monitoring, packet_sniffer
    
    if packet_sniffer:
        is_monitoring = False
        packet_sniffer.stop_sniffing()
        emit('monitoring_status', {'status': 'stopped', 'message': 'Monitoring stopped'})

if __name__ == '__main__':
    print("\n" + "="*70)
    print("🔍 NETWORK TRAFFIC MONITORING PLATFORM")
    print("="*70)
    print("\n✅ Starting server...")
    print("🌐 Access the web interface at: http://localhost:5000")
    print("\n⚠️  IMPORTANT NOTES:")
    print("   • Administrator/root privileges are required for packet sniffing")
    print("   • Run with: sudo python3 app.py (Linux/Mac)")
    print("   • Run as Administrator: python app.py (Windows)")
    print("   • If you don't have permissions, simulated data will be used")
    print("\n📊 Features:")
    print("   • Real-time packet capture")
    print("   • Protocol analysis (TCP/UDP/ICMP)")
    print("   • Service port mapping")
    print("   • Advanced filtering")
    print("   • Statistics dashboard")
    print("="*70 + "\n")
    
    socketio.run(app, debug=True, host='0.0.0.0', port=5000)