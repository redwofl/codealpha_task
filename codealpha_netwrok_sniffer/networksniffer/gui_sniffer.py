import threading
import socket
from scapy.all import sniff, rdpcap, wrpcap, IP, TCP, UDP, ICMP, DNS, DNSQR, Raw
import tkinter as tk
from tkinter import scrolledtext, messagebox, filedialog

# ================== GLOBAL STATE ==================
sniffing = False
live_packets = []
packet_store = []
current_filter = "ALL"
live_count = 0

# ================== UTILS ==================


def get_site(pkt):
    if pkt.haslayer(DNS) and pkt.haslayer(DNSQR):
        return pkt[DNSQR].qname.decode(errors="ignore")
    if pkt.haslayer(IP):
        try:
            return socket.gethostbyaddr(pkt[IP].dst)[0]
        except:
            return "Unknown"
    return "Unknown"

# ================== PACKET PROCESS ==================


def process_packet(pkt, live=True):
    global live_count

    if not pkt.haslayer(IP):
        return

    proto = "OTHER"
    is_http = False
    is_https = False

    if pkt.haslayer(TCP):
        proto = "TCP"
        if pkt[TCP].sport == 80 or pkt[TCP].dport == 80:
            is_http = True
        if pkt[TCP].sport == 443 or pkt[TCP].dport == 443:
            is_https = True
    elif pkt.haslayer(UDP):
        proto = "UDP"
    elif pkt.haslayer(ICMP):
        proto = "ICMP"

    payload = "-"
    if pkt.haslayer(Raw):
        payload = repr(pkt[Raw].load[:40])

    site = get_site(pkt)

    packet_text = (
        "=" * 60 + "\n"
        f"Source IP        : {pkt[IP].src}\n"
        f"Destination IP   : {pkt[IP].dst}\n"
        f"Protocol         : {proto}\n"
        f"Website          : {site}\n"
        f"Payload          : {payload}\n"
    )

    packet_store.append({
        "proto": proto,
        "http": is_http,
        "https": is_https,
        "text": packet_text
    })

    if live:
        live_packets.append(pkt)
        live_count += 1
        update_counter()

    render_packets()

# ================== RENDER + FILTER ==================


def render_packets():
    text.delete("1.0", tk.END)

    for pkt in packet_store:
        if current_filter == "TCP" and pkt["proto"] != "TCP":
            continue
        if current_filter == "UDP" and pkt["proto"] != "UDP":
            continue
        if current_filter == "HTTP" and not pkt["http"]:
            continue
        if current_filter == "HTTPS" and not pkt["https"]:
            continue

        start = text.index(tk.END)
        text.insert(tk.END, pkt["text"])
        end = text.index(tk.END)

        tag = pkt["proto"]
        if pkt["http"]:
            tag = "HTTP"
        if pkt["https"]:
            tag = "HTTPS"

        text.tag_add(tag, start, end)

# ================== COUNTER ==================


def update_counter():
    counter_label.config(text=f"Live Packets: {live_count}")

# ================== LIVE SNIFF ==================


def start_sniffing():
    global sniffing, live_count

    sniffing = True
    live_count = 0
    packet_store.clear()
    live_packets.clear()

    text.insert(tk.END, "🔴 Live sniffing started...\n\n")

    try:
        sniff(
            prn=lambda pkt: process_packet(pkt, live=True),
            stop_filter=lambda x: not sniffing,
            store=False
        )
    except Exception:
        messagebox.showerror(
            "Live Sniffing Error",
            "Npcap is not installed.\n\nUse PCAP file mode instead."
        )

# ================== STOP ==================


def stop_sniffing():
    global sniffing
    sniffing = False
    text.insert(tk.END, "\n🛑 Sniffing stopped. You can now apply filters.\n")

# ================== SAVE PCAP ==================


def save_pcap():
    if not live_packets:
        messagebox.showwarning("No Data", "No live packets to save.")
        return

    file = filedialog.asksaveasfilename(
        defaultextension=".pcap",
        filetypes=[("PCAP Files", "*.pcap")]
    )
    if file:
        wrpcap(file, live_packets)
        messagebox.showinfo("Saved", "PCAP file saved successfully.")

# ================== OPEN PCAP ==================


def open_pcap():
    global live_count

    file = filedialog.askopenfilename(
        filetypes=[("PCAP Files", "*.pcap")]
    )
    if not file:
        return

    try:
        packets = rdpcap(file)
    except Exception:
        messagebox.showerror("Error", "Invalid or empty PCAP file.")
        return

    packet_store.clear()
    live_count = 0
    text.delete("1.0", tk.END)

    for pkt in packets:
        process_packet(pkt, live=False)

    messagebox.showinfo("PCAP Loaded", f"{len(packets)} packets loaded.")

# ================== FILTER ==================


def set_filter(value):
    global current_filter
    current_filter = value
    render_packets()


# ================== GUI ==================
root = tk.Tk()
root.title("Network Sniffer (Clean UI)")
root.geometry("1200x650")

top = tk.Frame(root)
top.pack(pady=5)

tk.Button(top, text="Start", width=12,
          command=lambda: threading.Thread(target=start_sniffing, daemon=True).start()).grid(row=0, column=0, padx=5)

tk.Button(top, text="Stop", width=12,
          command=stop_sniffing).grid(row=0, column=1, padx=5)

tk.Button(top, text="Save PCAP", width=12,
          command=save_pcap).grid(row=0, column=2, padx=5)

tk.Button(top, text="Open PCAP", width=12,
          command=open_pcap).grid(row=0, column=3, padx=5)

filter_var = tk.StringVar(value="ALL")
tk.OptionMenu(
    top,
    filter_var,
    "ALL", "TCP", "UDP", "HTTP", "HTTPS",
    command=set_filter
).grid(row=0, column=4, padx=5)

counter_label = tk.Label(root, text="Live Packets: 0",
                         font=("Arial", 12, "bold"))
counter_label.pack(pady=8)

text = scrolledtext.ScrolledText(root, width=140, height=32)
text.pack(pady=10)

# ================== HIGHLIGHT COLORS ==================
text.tag_config("TCP", foreground="blue")
text.tag_config("UDP", foreground="green")
text.tag_config("HTTP", foreground="orange")
text.tag_config("HTTPS", foreground="red")
text.tag_config("OTHER", foreground="gray")

root.mainloop()
