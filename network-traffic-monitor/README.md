# 🌐 Network Traffic Monitoring & Analysis Platform

[![Python](https://img.shields.io/badge/Python-3.8+-blue.svg)](https://python.org)
[![Flask](https://img.shields.io/badge/Flask-2.3.3-green.svg)](https://flask.palletsprojects.com)
[![License](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

## 📡 Overview

A professional, real-time network traffic monitoring and analysis platform that captures, analyzes, and visualizes network packets. Built with Python Flask backend and a modern, responsive frontend interface.

### ✨ Features

- **Real-time Packet Capture** - Live network traffic monitoring with raw socket support
- **Protocol Analysis** - Detects TCP, UDP, and ICMP protocols
- **Service Mapping** - Automatically identifies services based on port numbers (HTTP, DNS, SSH, etc.)
- **Advanced Filtering** - Filter packets by protocol, source IP, and destination IP
- **Comprehensive Statistics** - Real-time packet counts, protocol distribution, packet sizes
- **Top Talkers** - Identifies most active source and destination IPs
- **Export Functionality** - Export captured logs to JSON format
- **Responsive Design** - Works on desktop, tablet, and mobile devices

## 🚀 Quick Start

### Prerequisites

- Python 3.8 or higher
- pip (Python package manager)
- Administrator/root privileges (for real packet sniffing)

### Installation

1. **Clone the repository**
```bash
git clone https://github.com/yourusername/network-traffic-monitor.git
cd network-traffic-monitor