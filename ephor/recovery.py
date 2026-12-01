"""Optional host recovery utility. Ephor's agent monitoring remains passive."""
import argparse
import ipaddress
import json
import socket
import sys
import time
import tomllib


def packet(mac):
    parts = mac.split(':')
    if len(parts) != 6 or any(len(p) != 2 for p in parts):
        raise ValueError('MAC must contain six colon-separated octets')
    try:
        raw = bytes(int(p, 16) for p in parts)
    except ValueError as exc:
        raise ValueError('invalid MAC address') from exc
    if raw[0] & 1 or raw == bytes(6):
        raise ValueError('MAC must be a unicast hardware address')
    return b'\xff' * 6 + raw * 16


def reachable(host, ports, timeout=2):
    for port in ports:
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return True
        except OSError:
            continue
    return False


def send(mac, broadcast, port=9):
    data = packet(mac)
    ipaddress.IPv4Address(broadcast)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.sendto(data, (broadcast, port))


def load(path):
    with open(path, 'rb') as f:
        config = tomllib.load(f)
    nodes = config.get('nodes', {})
    if not nodes:
        raise ValueError('configure at least one node')
    for name, node in nodes.items():
        ipaddress.IPv4Address(node['host'])
        ipaddress.IPv4Address(node['broadcast'])
        packet(node['mac'])
        if not node.get('ports') or any(not isinstance(p, int) or not 1 <= p <= 65535 for p in node['ports']):
            raise ValueError(f'{name}: ports must be a non-empty list of TCP ports')
    return config


def main(argv=None):
    parser = argparse.ArgumentParser(
        description='Optional LAN host recovery; run independently of the monitored hosts.'
    )
    parser.add_argument('--config', required=True)
    sub = parser.add_subparsers(dest='command', required=True)
    sub.add_parser('status')
    wake = sub.add_parser('wake')
    wake.add_argument('node')
    check = sub.add_parser('check', help='Check repeatedly and wake enabled offline nodes once')
    check.add_argument('--attempts', type=int, default=3)
    check.add_argument('--interval', type=int, default=20)
    args = parser.parse_args(argv)
    try:
        cfg = load(args.config)
        nodes = cfg['nodes']
        if args.command == 'wake':
            node = nodes[args.node]
            send(node['mac'], node['broadcast'])
            print(f'{args.node}: magic packet sent; boot not confirmed')
            return 0
        if args.command == 'status':
            result = {name: 'reachable' if reachable(n['host'], n['ports']) else 'unreachable'
                      for name, n in nodes.items()}
            print(json.dumps(result, indent=2))
            return 0 if all(v == 'reachable' for v in result.values()) else 1
        if not 1 <= args.attempts <= 10 or not 1 <= args.interval <= 300:
            raise ValueError('attempts must be 1–10 and interval 1–300 seconds')
        guard = cfg['guard']
        ipaddress.IPv4Address(guard['host'])
        pending = {name: node for name, node in nodes.items() if node.get('auto_wake', False)}
        for attempt in range(args.attempts):
            pending = {name: n for name, n in pending.items() if not reachable(n['host'], n['ports'])}
            if not pending:
                print('All enabled nodes reachable; no packets sent')
                return 0
            if attempt + 1 < args.attempts:
                time.sleep(args.interval)
        if not reachable(guard['host'], guard['ports']):
            print('Network guard unreachable; no packets sent', file=sys.stderr)
            return 1
        for name, node in pending.items():
            send(node['mac'], node['broadcast'])
            print(f'{name}: magic packet sent; boot not confirmed')
        return 0
    except (OSError, ValueError, KeyError, tomllib.TOMLDecodeError) as exc:
        print(f'recovery: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
