"""A host at the other end of a virtual Ethernet interface.

It has no network stack behind it: it reads and writes the frames of the interface
through BPF. It answers who has its addresses (ARP and neighbor discovery), prints
each UDP datagram it gets, and sends one for each line it is given.

Arguments: the interface, and the addresses the host has.
Input:     SOURCE PORT DESTINATION PORT HARDWARE-ADDRESS TEXT
Output:    ready
           got SOURCE PORT DESTINATION PORT TEXT
It ends with its input.
"""
import fcntl
import os
import socket
import struct
import sys
import threading
import traceback

HARDWARE = bytes.fromhex("020000000002")
IPV4, ARP, IPV6 = 0x0800, 0x0806, 0x86DD
UDP, ICMPV6 = 17, 58
NEIGHBOR_SOLICITATION, NEIGHBOR_ADVERTISEMENT = 135, 136


class Bpf:
    """The frames of an interface, as <net/bpf.h> of macOS gives them."""

    BIOCGBLEN = 0x40044266
    BIOCPROMISC = 0x20004269
    BIOCSETIF = 0x8020426C
    BIOCIMMEDIATE = 0x80044270
    BIOCSHDRCMPLT = 0x80044275
    BIOCSSEESENT = 0x80044277

    def __init__(self, interface):
        for number in range(256):
            try:
                self.device = os.open(f"/dev/bpf{number}", os.O_RDWR)
                break
            except OSError as error:
                last = error
        else:
            raise last
        on, off = struct.pack("I", 1), struct.pack("I", 0)
        fcntl.ioctl(self.device, self.BIOCSETIF, interface.encode().ljust(32, b"\0"))
        fcntl.ioctl(self.device, self.BIOCIMMEDIATE, on)
        fcntl.ioctl(self.device, self.BIOCSHDRCMPLT, on)
        fcntl.ioctl(self.device, self.BIOCSSEESENT, off)
        fcntl.ioctl(self.device, self.BIOCPROMISC)
        size = fcntl.ioctl(self.device, self.BIOCGBLEN, bytes(4))
        self.size = struct.unpack("I", size)[0]

    def write(self, frame):
        os.write(self.device, frame)

    def frames(self):
        while True:
            data = os.read(self.device, self.size)
            at = 0
            while at + 18 <= len(data):
                captured, _, header = struct.unpack_from("=IIH", data, at + 8)
                yield data[at + header : at + header + captured]
                at += (header + captured + 3) & ~3


def checksum(data):
    data += b"\0" * (len(data) % 2)
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def packed(address):
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    return socket.inet_pton(family, address)


def text_of(address):
    family = socket.AF_INET6 if len(address) == 16 else socket.AF_INET
    return socket.inet_ntop(family, address)


def ethernet(to, kind, content):
    return to + HARDWARE + struct.pack("!H", kind) + content


def ipv6(source, destination, protocol, content):
    """The packet around `content`, whose checksum is at `content`'s bytes 6 and 7
    for UDP, and 2 and 3 for ICMPv6, and zero so far."""
    pseudo = source + destination + struct.pack("!I3xB", len(content), protocol)
    total = struct.pack("!H", checksum(pseudo + content) or 0xFFFF)
    at = 6 if protocol == UDP else 2
    content = content[:at] + total + content[at + 2 :]
    # Neighbor discovery takes a hop limit of 255.
    head = struct.pack("!IHBB", 6 << 28, len(content), protocol, 255)
    return head + source + destination + content


def ipv4_udp(source, destination, content):
    pseudo = source + destination + struct.pack("!xBH", UDP, len(content))
    total = struct.pack("!H", checksum(pseudo + content) or 0xFFFF)
    content = content[:6] + total + content[8:]
    head = struct.pack("!BBHHHBB", 0x45, 0, 20 + len(content), 1, 0, 64, UDP)
    addresses = source + destination
    head += struct.pack("!H", checksum(head + b"\0\0" + addresses)) + addresses
    return head + content


def datagram(source, source_port, destination, port, hardware, text):
    source, destination = packed(source), packed(destination)
    payload = text.encode()
    udp = struct.pack("!HHHH", int(source_port), int(port), 8 + len(payload), 0) + payload
    to = bytes(int(part, 16) for part in hardware.split(":"))
    if len(source) == 16:
        return ethernet(to, IPV6, ipv6(source, destination, UDP, udp))
    return ethernet(to, IPV4, ipv4_udp(source, destination, udp))


def answer(frame, addresses):
    """The frame that tells who has one of `addresses`, if `frame` asks that."""
    asker, kind, content = frame[6:12], frame[12:14], frame[14:]
    if kind == struct.pack("!H", ARP) and content[6:8] == b"\0\1":
        source, target = content[8:18], content[24:28]
        if target in addresses:
            reply = content[:6] + b"\0\2" + HARDWARE + target + source
            return ethernet(asker, ARP, reply)
    if kind == struct.pack("!H", IPV6) and content[6:7] == bytes([ICMPV6]):
        source, message = content[8:24], content[40:]
        target = message[8:24]
        asks = message[:1] == bytes([NEIGHBOR_SOLICITATION])
        # One without a source looks for a duplicate of its own address.
        if asks and target in addresses and source != bytes(16):
            solicited_override = 0x60000000
            reply = struct.pack("!BBHI", NEIGHBOR_ADVERTISEMENT, 0, 0, solicited_override)
            reply += target + b"\2\1" + HARDWARE
            return ethernet(asker, IPV6, ipv6(target, source, ICMPV6, reply))
    return None


def received(frame):
    """What to print of a UDP datagram; `None` for another frame."""
    kind, content = frame[12:14], frame[14:]
    if kind == struct.pack("!H", IPV4) and content[9:10] == bytes([UDP]):
        source, destination = content[12:16], content[16:20]
        udp = content[(content[0] & 0xF) * 4 :]
    elif kind == struct.pack("!H", IPV6) and content[6:7] == bytes([UDP]):
        source, destination = content[8:24], content[24:40]
        udp = content[40:]
    else:
        return None
    source_port, port = struct.unpack_from("!HH", udp)
    text = udp[8:40].decode("latin-1")
    if not (text.isascii() and text.isprintable() and text and " " not in text):
        text = "?"
    return f"got {text_of(source)} {source_port} {text_of(destination)} {port} {text}"


def listen(device, addresses):
    for frame in device.frames():
        if frame[6:12] == HARDWARE:
            continue
        reply = answer(frame, addresses)
        if reply:
            device.write(reply)
        line = received(frame)
        if line:
            print(line, flush=True)


def or_exit(run, *arguments):
    try:
        run(*arguments)
    except BaseException:
        traceback.print_exc()
        os._exit(1)


def main(device, addresses):
    addresses = {packed(address) for address in addresses}
    listener = (listen, device, addresses)
    threading.Thread(target=or_exit, args=listener, daemon=True).start()
    print("ready", flush=True)
    for line in sys.stdin:
        device.write(datagram(*line.split()))
    os._exit(0)


if __name__ == "__main__":
    or_exit(lambda: main(Bpf(sys.argv[1]), sys.argv[2:]))
