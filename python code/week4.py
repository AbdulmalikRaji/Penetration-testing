from scapy.all import sniff
from scapy.layers.dot11 import Dot11, Dot11Beacon, Dot11Elt

def packet_handler(packet):
    if packet.haslayer(Dot11Beacon):
        ssid = packet[Dot11Elt].info.decode() if packet[Dot11Elt].info else "Hidden SSID"
        bssid = packet[Dot11].addr2
        print(f"Access Point: {ssid}, BSSID: {bssid}")

print("Scanning for Wi-Fi access points...")
sniff(iface="wlan0mon", prn=packet_handler, store=0)

if __name__ == "__main__":
    print("Starting Wi-Fi scan...")
    sniff(iface="wlan0mon", prn=packet_handler, store=0)