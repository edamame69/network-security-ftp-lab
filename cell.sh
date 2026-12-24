#!/bin/bash
# cách dùng: ~/cell.sh m_pasv_off
mkdir -p ~/pcap; sudo conntrack -F
sudo tcpdump -Z minh -ni enp2s0  -w ~/pcap/$1_out.pcap host 172.16.115.129 2>/dev/null &
sudo tcpdump -Z minh -ni enp26s0 -w ~/pcap/$1_in.pcap  host 10.10.10.2 2>/dev/null &
read -p "Chạy xong thí nghiệm trên Kali thì nhấn Enter... "
sudo pkill -INT tcpdump; sleep 1; ls -lh ~/pcap/$1_*.pcap
