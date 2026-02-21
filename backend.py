# backend.py
from fastapi import FastAPI, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import List, Dict
import csv
from io import StringIO
from pywebpush import webpush, WebPushException
import json
import nmap
from ipaddress import ip_address, AddressValueError
from fastapi import HTTPException

app = FastAPI(title="Stallions OT/IT Asset API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ====================== VAPID KEYS (GENERATE ONCE) ======================
VAPID_PRIVATE_KEY = "YOUR_PRIVATE_KEY_HERE"   # ← REPLACE
VAPID_PUBLIC_KEY  = "YOUR_PUBLIC_KEY_HERE"    # ← REPLACE
VAPID_CLAIMS = {"sub": "mailto:neela@stallions.com"}

subscriptions = []

# ====================== DATA + RISK CALCULATION ======================
RAW_CSV = """Device_ID,IP_Address,MAC_Address,Vendor,Device_Type,Protocol_Used,OS_or_Firmware,Open_Port,Lifecycle_Status,Network_Zone,Last_Seen_Days_Ago
DEV001,10.0.1.5,00:1A:2B:3C:4D:01,Dell,Application Server,HTTPS,Windows Server 2019,443,Modern,DataCenter,1
DEV002,10.0.1.8,00:1A:2B:3C:4D:02,HP,Database Server,SMBv1,Windows Server 2008,445,EOL,Internal,2
DEV003,10.0.2.12,00:1A:2B:3C:4D:03,Cisco,Managed Switch,DNS,IOS 15.2,53,Legacy,CoreNetwork,0
DEV004,10.0.2.15,00:1A:2B:3C:4D:04,Unknown,PLC Controller,Modbus,Firmware v2.1,502,Unknown,OT_Network,5
DEV005,10.0.3.7,00:1A:2B:3C:4D:05,Siemens,HMI Terminal,Telnet,Firmware v1.3,23,Legacy,OT_Network,3
DEV006,10.0.3.10,00:1A:2B:3C:4D:06,Unknown,Smart Meter,FTP,Firmware v3.0,21,EOL,FieldNetwork,7
DEV007,10.0.4.22,00:1A:2B:3C:4D:07,Lenovo,Workstation,HTTPS,Windows 10,443,Modern,UserZone,0
DEV008,10.0.4.25,00:1A:2B:3C:4D:08,Juniper,Firewall,HTTPS,Junos OS,443,Modern,Perimeter,0
DEV009,10.0.5.30,00:1A:2B:3C:4D:09,Unknown,RTU,Modbus,Firmware v1.0,502,Unknown,OT_Network,10
DEV010,10.0.5.35,00:1A:2B:3C:4D:10,IBM,File Server,SMBv1,Windows Server 2003,445,EOL,ArchiveZone,15
DEV011,10.0.6.5,00:1A:2B:3C:4D:11,Dell,Backup Server,FTP,Linux 5.0,21,Legacy,Internal,3
DEV012,10.0.6.8,00:1A:2B:3C:4D:12,Unknown,Traffic Controller,Telnet,Firmware v1.1,23,Unknown,FieldNetwork,6
DEV013,10.0.7.10,00:1A:2B:3C:4D:13,Cisco,Router,DNS,IOS 12.4,53,Legacy,CoreNetwork,0
DEV014,10.0.7.12,00:1A:2B:3C:4D:14,Unknown,RTU,Modbus,Firmware v1.2,502,EOL,Internal,9
DEV015,10.0.8.15,00:1A:2B:3C:4D:15,HP,Print Server,SMBv1,Windows Server 2008,445,Legacy,UserZone,4
DEV016,10.0.9.20,00:1A:2B:3C:4D:16,Unknown,SCADA Node,Modbus,Firmware v3.3,502,Unknown,OT_Network,12
DEV017,10.0.9.25,00:1A:2B:3C:4D:17,Lenovo,Laptop,HTTPS,Windows 11,443,Modern,UserZone,0
DEV018,10.0.10.5,00:1A:2B:3C:4D:18,Unknown,Energy Meter,FTP,Firmware v2.0,21,EOL,FieldNetwork,8
DEV019,10.0.10.7,00:1A:2B:3C:4D:19,Siemens,HMI,Telnet,Firmware v1.5,23,Legacy,OT_Network,6
DEV020,10.0.11.2,00:1A:2B:3C:4D:20,IBM,Archive Server,SMBv1,AIX 6.1,445,EOL,ArchiveZone,14"""

def calculate_risk(row):
    risk = 0
    p = row["Protocol_Used"]
    if p == "Telnet": risk += 40
    elif p == "SMBv1": risk += 35
    elif p == "FTP": risk += 30
    elif p == "Modbus": risk += 25

    l = row["Lifecycle_Status"]
    if l == "Legacy": risk += 20
    elif l == "EOL": risk += 40
    elif l == "Unknown": risk += 30

    if row["Vendor"] == "Unknown": risk += 25
    if int(row["Last_Seen_Days_Ago"]) > 5: risk += 10
    if p == "Modbus" and row["Network_Zone"] == "Internal": risk += 50
    return risk

devices = []
reader = csv.DictReader(StringIO(RAW_CSV))
for row in reader:
    row["Risk_Score"] = calculate_risk(row)
    devices.append(row)

devices.sort(key=lambda x: x["Risk_Score"], reverse=True)

# ====================== API ENDPOINTS ======================
@app.get("/devices")
async def get_devices():
    return devices

@app.get("/high-risk")
async def get_high_risk(threshold: int = Query(70)):
    return [d for d in devices if d["Risk_Score"] >= threshold]

@app.get("/summary")
async def get_summary():
    critical = len([d for d in devices if d["Risk_Score"] >= 100])
    high = len([d for d in devices if 70 <= d["Risk_Score"] < 100])
    modbus_it = len([d for d in devices if d["Protocol_Used"] == "Modbus" and d["Network_Zone"] == "Internal"])
    unknown = len([d for d in devices if d["Vendor"] == "Unknown"])
    return {
        "total_devices": len(devices),
        "critical": critical,
        "high": high,
        "modbus_in_it_zone": modbus_it,
        "unknown_vendor": unknown
    }

# ====================== PUSH NOTIFICATIONS ======================
class PushSubscription(BaseModel):
    endpoint: str
    keys: dict

@app.post("/subscribe")
async def subscribe(sub: PushSubscription):
    subscriptions.append(sub.dict())
    return {"status": "subscribed", "total_subscribers": len(subscriptions)}

@app.post("/send-test-notification")
async def send_test_notification():
    if not subscriptions:
        return {"sent": 0, "message": "No subscribers yet"}
    
    sent = 0
    for sub in subscriptions[:]:
        try:
            webpush(
                subscription_info=sub,
                data=json.dumps({
                    "title": "🚨 Stallions Security Alert",
                    "body": "High-risk device detected! Check dashboard now.",
                    "icon": "https://via.placeholder.com/192/22d3ee/ffffff",
                    "url": "http://localhost:5500"
                }),
                vapid_private_key=VAPID_PRIVATE_KEY,
                vapid_claims=VAPID_CLAIMS
            )
            sent += 1
        except Exception:
            pass  # remove dead subscriptions in production
    return {"sent": sent, "total": len(subscriptions)}
def is_valid_ip(ip_str: str) -> bool:
    try:
        ip_address(ip_str)
        return True
    except AddressValueError:
        return False
@app.post("/add-device")
async def add_device(device: dict):
    # You can validate / enrich here
    device["Risk_Score"] = calculate_risk(device)
    
    # In real app: save to file / database
    # For now: just add to in-memory list
    devices.append(device)
    devices.sort(key=lambda x: x["Risk_Score"], reverse=True)
    
    # Optional: notify via push
    # await send_push_to_all(f"New device added: {device['IP_Address']} ({device['Device_Type']})")
    
    return {"status": "added", "device": device}
@app.post("/add-device")
async def add_device(device: dict):
    # You can validate / enrich here
    device["Risk_Score"] = calculate_risk(device)
    
    # In real app: save to file / database
    # For now: just add to in-memory list
    devices.append(device)
    devices.sort(key=lambda x: x["Risk_Score"], reverse=True)
    
    # Optional: notify via push
    # await send_push_to_all(f"New device added: {device['IP_Address']} ({device['Device_Type']})")
    
    return {"status": "added", "device": device}
@app.get("/scan-ip")
async def scan_ip(ip: str = Query(..., title="IP Address to scan")):
    if not is_valid_ip(ip):
        raise HTTPException(status_code=400, detail="Invalid IP address format")

    try:
        nm = nmap.PortScanner()
        nm.scan(hosts=ip, arguments='-Pn -O -sV -T4 --host-timeout 12s')

        if ip not in nm.all_hosts() or nm[ip].state() == 'down':
            return {
                "IP_Address": ip, "Status": "DOWN", "OS_or_Firmware": "Unknown",
                "Version": "N/A", "Risk_Score": 0, "Risk_Level": "Unknown",
                "Network_Zone": "Unknown", "Last_Seen_Days_Ago": 999,
                "Vendor": "Unknown", "Device_Type": "Unknown", "Open_Ports": [],
                "Lifecycle_Status": "Unknown"
            }

        host = nm[ip]
        state = host.state().upper()

        # OS detection
        os_guess = "Unknown"
        if host.get('osmatch') and len(host['osmatch']) > 0:
            best = host['osmatch'][0]
            os_guess = f"{best['name']} (Accuracy: {best['accuracy']}%)"

        # Open ports + services + risk
        open_ports = []
        risk = 0
        for proto in ['tcp', 'udp']:
            if proto in host:
                for port, info in host[proto].items():
                    if info['state'] == 'open':
                        svc = info.get('name', 'unknown')
                        prod = info.get('product', '')
                        ver = info.get('version', '')
                        full = f"{port}/{svc}"
                        if prod or ver:
                            full += f" {prod} {ver}".strip()
                        open_ports.append(full)

                        s = svc.lower()
                        if 'telnet' in s or port == '23': risk += 40
                        elif 'smb' in s or port == '445': risk += 35
                        elif 'ftp' in s or port == '21': risk += 30
                        elif 'modbus' in s or port == '502': risk += 25

        # Lifecycle guess
        lifecycle = "Modern"
        osl = os_guess.lower()
        if any(x in osl for x in ['2003','2008','xp','vista','7 ','ios 12','firmware v1','linux 2.6','aix 6']):
            lifecycle = "EOL"
        elif any(x in osl for x in ['legacy','old','15.2','12.4']):
            lifecycle = "Legacy"
        if lifecycle == "EOL": risk += 40
        elif lifecycle == "Legacy": risk += 20

        # Zone auto-detect (customize ranges as needed)
        zone = "Internal"
        if ip.startswith('10.0.'):
            try:
                octet = int(ip.split('.')[2])
                if octet <= 1: zone = "DataCenter"
                elif octet <= 4: zone = "UserZone"
                else: zone = "OT_Network"
            except:
                pass

        vendor = "Local MAC Detected" if 'addresses' in host and 'mac' in host['addresses'] else "Unknown"

        risk_level = "Critical" if risk >= 100 else "High" if risk >= 70 else "Medium" if risk >= 40 else "Low"

        device_type = "Unknown (Scanned)"
        if "windows" in osl: device_type = "Workstation/Server"
        elif "cisco" in osl or "ios" in osl: device_type = "Router/Switch"
        elif "modbus" in str(open_ports).lower(): device_type = "PLC/HMI"

        return {
            "IP_Address": ip,
            "Status": state,
            "OS_or_Firmware": os_guess,
            "Version": "; ".join(open_ports[:5]) if open_ports else "No services detected",
            "Risk_Score": risk,
            "Risk_Level": risk_level,
            "Network_Zone": zone,
            "Last_Seen_Days_Ago": 0 if state == "UP" else 30,
            "Vendor": vendor,
            "Device_Type": device_type,
            "Open_Ports": open_ports,
            "Lifecycle_Status": lifecycle
        }

    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Scan failed: {str(e)}. Make sure nmap is installed.")
if __name__ == "__main__":
    import uvicorn
    uvicorn.run("backend:app", host="0.0.0.0", port=8000, reload=True)