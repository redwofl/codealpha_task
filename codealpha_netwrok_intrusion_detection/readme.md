# Network Intrusion Detection System (NIDS)

A web-based Network Intrusion Detection System using:
- Snort (IDS Engine)
- Flask + Socket.IO (Backend)
- React (Frontend Dashboard)

## Features
- Start / Stop IDS
- Live intrusion alerts (WebSocket)
- Attack type detection (ICMP, TCP, UDP)
- Severity classification
- Real-time graphs
- IP blocking

## Project Architecture
- Backend runs on Linux (Snort requirement)
- Frontend runs on Windows or Linux
- Dashboard communicates via REST + WebSocket

## How to Run

### Backend (Linux / WSL)
```bash
cd backend
pip install -r requirements.txt
sudo python3 app.py
