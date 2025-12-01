import util

# Your program should send TTLs in the range [1, TRACEROUTE_MAX_TTL] inclusive.
# Technically IPv4 supports TTLs up to 255, but in practice this is excessive.
# Most traceroute implementations cap at approximately 30.  The unit tests
# assume you don't change this number.
TRACEROUTE_MAX_TTL = 30

# Cisco seems to have standardized on UDP ports [33434, 33464] for traceroute.
# While not a formal standard, it appears that some routers on the internet
# will only respond with time exceeded ICMP messages to UDP packets send to
# those ports.  Ultimately, you can choose whatever port you like, but that
# range seems to give more interesting results.
TRACEROUTE_PORT_NUMBER = 33434  # Cisco traceroute port number.

# Sometimes packets on the internet get dropped.  PROBE_ATTEMPT_COUNT is the
# maximum number of times your traceroute function should attempt to probe a
# single router before giving up and moving on.
PROBE_ATTEMPT_COUNT = 3

class IPv4:
    # Each member below is a field from the IPv4 packet header.  They are
    # listed below in the order they appear in the packet.  All fields should
    # be stored in host byte order.
    #
    # You should only modify the __init__() method of this class.
    version: int
    header_len: int  # Note length in bytes, not the value in the packet.
    tos: int         # Also called DSCP and ECN bits (i.e. on wikipedia).
    length: int      # Total length of the packet.
    id: int
    flags: int
    frag_offset: int
    ttl: int
    proto: int
    cksum: int
    src: str
    dst: str

    def __init__(self, buffer: bytes):
        binary_str = ''.join(format(byte, '08b') for byte in buffer)
        self.version = int(binary_str[0:4], 2)
        self.header_len = int(binary_str[4:8], 2) * 4
        self.tos = int(binary_str[8:16], 2)
        self.length = int(binary_str[16:32], 2)
        self.id = int(binary_str[32:48], 2)
        self.flags = int(binary_str[48:51], 2)
        self.frag_offset = int(binary_str[51:64], 2)
        self.ttl = int(binary_str[64:72], 2)
        self.proto = int(binary_str[72:80], 2)
        self.cksum = int(binary_str[80:96], 2)
        self.src = '.'.join(str(int(binary_str[i:i+8], 2)) for i in range(96, 128, 8))
        self.dst = '.'.join(str(int(binary_str[i:i+8], 2)) for i in range(128, 160, 8))

    def __str__(self) -> str:
        return f"IPv{self.version} (tos 0x{self.tos:x}, ttl {self.ttl}, " + \
            f"id {self.id}, flags 0x{self.flags:x}, " + \
            f"offset {self.frag_offset}, " + \
            f"proto {self.proto}, header_len {self.header_len}, " + \
            f"len {self.length}, cksum 0x{self.cksum:x}) " + \
            f"{self.src} > {self.dst}"


class ICMP:
    # Each member below is a field from the ICMP header.  They are listed below
    # in the order they appear in the packet.  All fields should be stored in
    # host byte order.
    #
    # You should only modify the __init__() function of this class.
    type: int
    code: int
    cksum: int

    def __init__(self, buffer: bytes):
        binary_str = ''.join(format(byte, '08b') for byte in buffer)
        self.type = int(binary_str[0:8], 2)
        self.code = int(binary_str[8:16], 2)
        self.cksum = int(binary_str[16:32], 2)

    def __str__(self) -> str:
        return f"ICMP (type {self.type}, code {self.code}, " + \
            f"cksum 0x{self.cksum:x})"


class UDP:
    # Each member below is a field from the UDP header.  They are listed below
    # in the order they appear in the packet.  All fields should be stored in
    # host byte order.
    #
    # You should only modify the __init__() function of this class.
    src_port: int
    dst_port: int
    len: int
    cksum: int

    def __init__(self, buffer: bytes):
        binary_str = ''.join(format(byte, '08b') for byte in buffer)
        self.src_port = int(binary_str[0:16], 2)
        self.dst_port = int(binary_str[16:32], 2)
        self.len = int(binary_str[32:48], 2)
        self.cksum = int(binary_str[48:64], 2)

    def __str__(self) -> str:
        return f"UDP (src_port {self.src_port}, dst_port {self.dst_port}, " + \
            f"len {self.len}, cksum 0x{self.cksum:x})"


def traceroute(sendsock: util.Socket, recvsock: util.Socket, ip: str) \
        -> list[list[str]]:
    """ Run traceroute and returns the discovered path.

    Calls util.print_result() on the result of each TTL's probes to show
    progress.

    Arguments:
    sendsock -- This is a UDP socket you will use to send traceroute probes.
    recvsock -- This is the socket on which you will receive ICMP responses.
    ip -- This is the IP address of the end host you will be tracerouting.

    Returns:
    A list of lists representing the routers discovered for each ttl that was
    probed.  The ith list contains all of the routers found with TTL probe of
    i+1.   The routers discovered in the ith list can be in any order.  If no
    routers were found, the ith list can be empty.  If `ip` is discovered, it
    should be included as the final element in the list.
    """

    def check_ipv4_header() -> bool:
        ipv4 = IPv4(buf[:20])
        if ipv4.proto != 1:
            return False
        if ipv4.length != len(buf):
            return False
        if ipv4.header_len > 20:
            return False
        return True

    def check_icmp_load() -> bool:
        ipv4 = IPv4(buf[28:48])
        udp = UDP(buf[48:56])
        if ipv4.dst != ip:
            return False
        if udp.dst_port != port:
            return False
        return True

    msg = "Hello".encode()
    routers_path = []
    for ttl in range(1, TRACEROUTE_MAX_TTL+1):
        routers = set()
        port = TRACEROUTE_PORT_NUMBER + ttl
        for i in range(PROBE_ATTEMPT_COUNT):
            sendsock.set_ttl(ttl)
            sendsock.sendto(msg, (ip, port))
            if recvsock.recv_select() is False: 
                continue
            buf, addr = recvsock.recvfrom()
            if (len (buf) < 20 + 8 + 20 + 8):
                continue
            if check_ipv4_header() is False:
                continue
            icmp = ICMP(buf[20:28])
            if check_icmp_load() is False:
                continue
            if icmp.type == 11 and icmp.code == 0:
                # Time Exceeded and TTL expired
                routers.add(addr[0])
                if len(routers) >= PROBE_ATTEMPT_COUNT:
                    break
            elif icmp.type == 3 and icmp.code == 3:  
                # Destination Unreachable and not Port Unreachable
                routers.add(addr[0])
                util.print_result(list(routers), ttl)
                routers_path.append((list(routers)))
                return routers_path
        util.print_result(list(routers), ttl)
        routers_path.append(list(routers))
    return routers_path

if __name__ == '__main__':
    args = util.parse_args()
    ip_addr = util.gethostbyname(args.host)
    print(f"traceroute to {args.host} ({ip_addr})")
    traceroute(util.Socket.make_udp(), util.Socket.make_icmp(), ip_addr)
