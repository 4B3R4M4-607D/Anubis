#!/usr/bin/env python3
"""Validate the resolved Compose topology without connecting to Docker."""
import json
import sys

with open(sys.argv[1]) as handle:
    config = json.load(handle)

services = config['services']
networks = config['networks']
errors = []
if not networks.get('lab', {}).get('internal'):
    errors.append('application network lab must remain internal')
if networks.get('ingress', {}).get('internal', False):
    errors.append('ingress must provide the default gateway for port publishing')
if set(services.get('edge', {}).get('networks', {})) != {'lab', 'ingress'}:
    errors.append('edge must connect to both lab and ingress')

ports = set()
for name, service in services.items():
    if name != 'edge' and set(service.get('networks', {})) != {'lab'}:
        errors.append(f'{name}: application/database must stay on lab only')
    if name != 'edge' and service.get('ports'):
        errors.append(f'{name}: host ports must be published by edge only')
    for binding in service.get('ports', []):
        port = int(binding['published'])
        if binding.get('host_ip') != '127.0.0.1' or not 30000 <= port <= 65535:
            errors.append(f'{name}: invalid host binding {binding}')
        if port in ports:
            errors.append(f'duplicate host port: {port}')
        ports.add(port)

if errors:
    for error in errors:
        print(f'INVALID: {error}', file=sys.stderr)
    sys.exit(1)
print('Topology valid: only edge publishes loopback ports; apps/databases remain internal.')
