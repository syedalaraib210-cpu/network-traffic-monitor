// Initialize Socket.IO connection
const socket = io();

// Global variables
let packets = [];
let autoRefreshInterval = null;

// DOM Elements
const startBtn = document.getElementById('startBtn');
const stopBtn = document.getElementById('stopBtn');
const clearBtn = document.getElementById('clearBtn');
const exportBtn = document.getElementById('exportBtn');
const applyFilterBtn = document.getElementById('applyFilterBtn');
const resetFilterBtn = document.getElementById('resetFilterBtn');
const protocolFilter = document.getElementById('protocolFilter');
const srcFilter = document.getElementById('srcFilter');
const dstFilter = document.getElementById('dstFilter');
const packetsTableBody = document.getElementById('packetsTableBody');

// Socket event listeners
socket.on('connect', () => {
    console.log('✅ Connected to monitoring server');
    showNotification('Connected to server', 'success');
});

socket.on('disconnect', () => {
    console.log('❌ Disconnected from server');
    showNotification('Disconnected from server', 'error');
});

socket.on('new_packet', (packet) => {
    // Add new packet to the beginning of the array
    packets.unshift(packet);
    
    // Keep only last 1000 packets for display
    if (packets.length > 1000) {
        packets.pop();
    }
    
    // Update display based on current filter
    applyCurrentFilter();
    
    // Update statistics
    updateStatistics();
});

socket.on('monitoring_status', (data) => {
    updateMonitoringStatus(data.status === 'started');
    showNotification(data.message, 'info');
});

// Control button event listeners
startBtn.addEventListener('click', () => {
    socket.emit('start_monitoring');
    startBtn.disabled = true;
    stopBtn.disabled = false;
    addToLog('Monitoring started', 'success');
});

stopBtn.addEventListener('click', () => {
    socket.emit('stop_monitoring');
    startBtn.disabled = false;
    stopBtn.disabled = true;
    addToLog('Monitoring stopped', 'warning');
});

clearBtn.addEventListener('click', async () => {
    if (confirm('Are you sure you want to clear all packet logs?')) {
        const response = await fetch('/api/clear');
        if (response.ok) {
            packets = [];
            updatePacketTable([]);
            updateStatistics();
            addToLog('All logs cleared', 'info');
            showNotification('Logs cleared successfully', 'success');
        }
    }
});

exportBtn.addEventListener('click', async () => {
    try {
        const response = await fetch('/api/export');
        const data = await response.json();
        
        // Create download link
        const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `network_logs_${new Date().toISOString().slice(0,19)}.json`;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
        
        showNotification('Logs exported successfully', 'success');
        addToLog(`Exported ${data.total_packets} packets to JSON`, 'info');
    } catch (error) {
        console.error('Export failed:', error);
        showNotification('Export failed', 'error');
    }
});

applyFilterBtn.addEventListener('click', () => {
    applyCurrentFilter();
    addToLog('Filter applied', 'info');
});

resetFilterBtn.addEventListener('click', () => {
    protocolFilter.value = 'all';
    srcFilter.value = '';
    dstFilter.value = '';
    applyCurrentFilter();
    addToLog('Filters reset', 'info');
});

// Update monitoring status UI
function updateMonitoringStatus(isActive) {
    const statusDot = document.querySelector('.status-dot');
    const statusText = document.querySelector('.status-text');
    
    if (isActive) {
        statusDot.classList.remove('offline');
        statusDot.classList.add('online');
        statusText.textContent = 'Monitoring Active - Capturing Packets';
    } else {
        statusDot.classList.remove('online');
        statusDot.classList.add('offline');
        statusText.textContent = 'Not Monitoring - Click Start to Begin';
    }
}

// Apply current filters
async function applyCurrentFilter() {
    const protocol = protocolFilter.value;
    const srcIp = srcFilter.value;
    const dstIp = dstFilter.value;
    
    try {
        // Build query parameters
        const params = new URLSearchParams();
        if (protocol !== 'all') params.append('protocol', protocol);
        if (srcIp) params.append('src_ip', srcIp);
        if (dstIp) params.append('dst_ip', dstIp);
        params.append('limit', '200');
        
        const response = await fetch(`/api/packets?${params.toString()}`);
        const filteredPackets = await response.json();
        
        updatePacketTable(filteredPackets);
    } catch (error) {
        console.error('Error applying filter:', error);
    }
}

// Update packet table
function updatePacketTable(packetsToShow) {
    if (!packetsTableBody) return;
    
    if (!packetsToShow || packetsToShow.length === 0) {
        packetsTableBody.innerHTML = `
            <tr class="empty-state">
                <td colspan="8">
                    <div class="empty-message">
                        <span class="empty-icon">🔍</span>
                        <p>No packets found</p>
                        <small>Try adjusting your filters or start monitoring</small>
                    </div>
                </td>
            </tr>
        `;
        return;
    }
    
    packetsTableBody.innerHTML = packetsToShow.map(packet => {
        // Determine protocol badge class
        let protocolClass = '';
        let protocolDisplay = packet.protocol || 'N/A';
        
        switch(packet.protocol) {
            case 'TCP':
                protocolClass = 'tcp';
                break;
            case 'UDP':
                protocolClass = 'udp';
                break;
            case 'ICMP':
                protocolClass = 'icmp';
                break;
            default:
                protocolClass = '';
        }
        
        return `
            <tr>
                <td><code>${packet.timestamp || 'N/A'}</code></td>
                <td><strong>${escapeHtml(packet.src_ip || 'N/A')}</strong></td>
                <td>${escapeHtml(packet.dst_ip || 'N/A')}</td>
                <td><span class="protocol-badge-table ${protocolClass}">${protocolDisplay}</span></td>
                <td>${packet.packet_size || 0} <span style="font-size: 10px;">bytes</span></td>
                <td>${packet.src_port || '-'}</td>
                <td>${packet.dst_port || '-'}</td>
                <td>${packet.service || 'Unknown'}</td>
            </tr>
        `;
    }).join('');
}

// Escape HTML to prevent XSS
function escapeHtml(text) {
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
}

// Update statistics
async function updateStatistics() {
    try {
        const response = await fetch('/api/stats');
        const stats = await response.json();
        
        // Update total packets
        document.getElementById('totalPackets').textContent = stats.total_packets.toLocaleString();
        
        // Update average packet size
        document.getElementById('avgPacketSize').textContent = Math.round(stats.avg_packet_size);
        
        // Update min/max packet sizes
        document.getElementById('minPacketSize').textContent = stats.min_packet_size;
        document.getElementById('maxPacketSize').textContent = stats.max_packet_size;
        
        // Update protocol counts
        document.getElementById('tcpCount').textContent = stats.protocol_stats.TCP || 0;
        document.getElementById('udpCount').textContent = stats.protocol_stats.UDP || 0;
        document.getElementById('icmpCount').textContent = stats.protocol_stats.ICMP || 0;
        
        // Calculate percentages for bars
        const total = stats.total_packets || 1;
        const tcpPercent = ((stats.protocol_stats.TCP || 0) / total) * 100;
        const udpPercent = ((stats.protocol_stats.UDP || 0) / total) * 100;
        const icmpPercent = ((stats.protocol_stats.ICMP || 0) / total) * 100;
        
        document.getElementById('tcpBar').style.width = `${tcpPercent}%`;
        document.getElementById('udpBar').style.width = `${udpPercent}%`;
        document.getElementById('icmpBar').style.width = `${icmpPercent}%`;
        
        // Update top talkers
        updateTopTalkers(stats.top_sources, 'topSources');
        updateTopTalkers(stats.top_destinations, 'topDestinations');
        
    } catch (error) {
        console.error('Error fetching statistics:', error);
    }
}

// Update top talkers display
function updateTopTalkers(talkers, elementId) {
    const container = document.getElementById(elementId);
    if (!container) return;
    
    if (!talkers || talkers.length === 0) {
        container.innerHTML = '<div class="talker-item">No data available</div>';
        return;
    }
    
    container.innerHTML = talkers.map(talker => `
        <div class="talker-item">
            <span class="talker-ip">${escapeHtml(talker.ip)}</span>
            <span class="talker-count">${talker.count} packets</span>
        </div>
    `).join('');
}

// Add to log (console and UI)
function addToLog(message, type = 'info') {
    const timestamp = new Date().toLocaleTimeString();
    const logEntry = `[${timestamp}] ${message}`;
    
    console.log(logEntry);
    
    // You can add a log display area if needed
    // For now, we'll just console.log
}

// Show notification
function showNotification(message, type = 'info') {
    // Create notification element
    const notification = document.createElement('div');
    notification.className = `notification notification-${type}`;
    notification.textContent = message;
    notification.style.cssText = `
        position: fixed;
        top: 20px;
        right: 20px;
        padding: 12px 20px;
        background: ${type === 'success' ? '#48bb78' : type === 'error' ? '#f56565' : '#4299e1'};
        color: white;
        border-radius: 8px;
        font-size: 14px;
        z-index: 1000;
        animation: slideIn 0.3s ease;
        box-shadow: 0 4px 6px rgba(0,0,0,0.1);
    `;
    
    document.body.appendChild(notification);
    
    // Remove after 3 seconds
    setTimeout(() => {
        notification.style.animation = 'slideOut 0.3s ease';
        setTimeout(() => notification.remove(), 300);
    }, 3000);
}

// Add CSS animations
const style = document.createElement('style');
style.textContent = `
    @keyframes slideIn {
        from {
            transform: translateX(100%);
            opacity: 0;
        }
        to {
            transform: translateX(0);
            opacity: 1;
        }
    }
    
    @keyframes slideOut {
        from {
            transform: translateX(0);
            opacity: 1;
        }
        to {
            transform: translateX(100%);
            opacity: 0;
        }
    }
`;
document.head.appendChild(style);

// Auto-refresh statistics every 2 seconds
setInterval(() => {
    if (document.visibilityState === 'visible') {
        updateStatistics();
    }
}, 2000);

// Initial load
updateStatistics();
addToLog('Application loaded - Ready to monitor network traffic', 'info');

// Handle page unload
window.addEventListener('beforeunload', () => {
    if (stopBtn.disabled === false) {
        socket.emit('stop_monitoring');
    }
});

// Keyboard shortcuts
document.addEventListener('keydown', (e) => {
    // Ctrl+S: Start monitoring
    if (e.ctrlKey && e.key === 's') {
        e.preventDefault();
        if (startBtn.disabled === false) startBtn.click();
    }
    // Ctrl+E: Stop monitoring
    else if (e.ctrlKey && e.key === 'e') {
        e.preventDefault();
        if (stopBtn.disabled === false) stopBtn.click();
    }
    // Ctrl+L: Clear logs
    else if (e.ctrlKey && e.key === 'l') {
        e.preventDefault();
        if (clearBtn.disabled === false) clearBtn.click();
    }
});

// Add tooltips to buttons
startBtn.setAttribute('data-tooltip', 'Start capturing network packets (Ctrl+S)');
stopBtn.setAttribute('data-tooltip', 'Stop capturing network packets (Ctrl+E)');
clearBtn.setAttribute('data-tooltip', 'Clear all captured packet logs (Ctrl+L)');
exportBtn.setAttribute('data-tooltip', 'Export logs to JSON file');