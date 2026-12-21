#!/usr/bin/env python3
"""Generate CLI metadata and protobuf reflection fields from read-only primary Go."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import tempfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--check', action='store_true')
args = parser.parse_args()
baseline = Path('/root/Xray-core')
target = Path(__file__).resolve().parents[2] / 'main/commands/all/api/schema.json'


def fields(data):
    def varint(pos):
        value = shift = 0
        while True:
            byte = data[pos]
            pos += 1
            value |= (byte & 127) << shift
            if byte < 128:
                return value, pos
            shift += 7
    result = []
    pos = 0
    while pos < len(data):
        tag, pos = varint(pos)
        wire = tag & 7
        if wire == 0:
            value, pos = varint(pos)
        elif wire == 2:
            size, pos = varint(pos)
            value, pos = data[pos:pos+size], pos+size
        elif wire in [1, 5]:
            size = 8 if wire == 1 else 4
            value, pos = data[pos:pos+size], pos+size
        else:
            raise ValueError(wire)
        result.append((tag >> 3, value))
    return result


def many(data, number):
    return [value for key, value in fields(data) if key == number]


def one(data, number, default=b''):
    return next(iter(many(data, number)), default)


messages, enums = {}, {}


def enum(data, prefix):
    name = prefix + '.' + one(data, 1).decode()
    enums[name] = {str(one(value, 2, 0)): one(value, 1).decode() for value in many(data, 2)}


def message(data, prefix):
    name = prefix + '.' + one(data, 1).decode()
    messages[name] = {'map_entry': bool(one(one(data, 7), 7, 0)), 'fields': [
        {'name': one(value, 10, one(value, 1)).decode(), 'number': one(value, 3, 0), 'kind': one(value, 5, 0), 'repeated': one(value, 4, 0) == 3, 'type': one(value, 6).decode().lstrip('.')}
        for value in many(data, 2)
    ]}
    for nested in many(data, 3):
        message(nested, name)
    for nested in many(data, 4):
        enum(nested, name)


with tempfile.TemporaryDirectory(prefix='xray-api-schema-') as directory:
    output = Path(directory) / 'schema.pb'
    files = sorted(p.relative_to(baseline).as_posix() for p in baseline.rglob('*.proto') if '.git' not in p.parts and not any(part in ['shadowsocks_2022', 'wireguard', 'xdrive', 'sudoku', 'xicmp', 'xmc'] for part in p.parts))
    subprocess.run(['protoc', '-I.', '--include_imports', '--descriptor_set_out=' + str(output), *files], cwd=baseline, check=True)
    for file in many(output.read_bytes(), 1):
        package = one(file, 2).decode()
        for definition in many(file, 4):
            message(definition, package)
        for definition in many(file, 5):
            enum(definition, package)
commands = {}
for source in sorted((baseline / 'main/commands/all/api').glob('*.go')):
    text = source.read_text()
    usage = re.search(r'UsageLine:\s*(?:`([^`]+)`|"([^"]+)")', text)
    if not usage or source.stem == 'api':
        continue
    usage = (usage.group(1) or usage.group(2)).replace('{{.Exec}}', 'xray')
    name = usage.split()[2]
    short = re.search(r'Short:\s*"([^"]+)"', text).group(1)
    long = re.search(r'Long:\s*`([^`]+)`', text).group(1).strip().replace('{{.Exec}}', 'xray').replace('{{.LongName}}', 'api ' + name)
    commands[source.stem] = {'name': name, 'usage': usage, 'short': short, 'long': long}
content = json.dumps({'commands': commands, 'messages': messages, 'enums': enums}, sort_keys=True, indent=2) + '\n'
if args.check:
    assert target.read_text() == content, 'API CLI schema metadata differs from primary'
else:
    target.write_text(content)
print(f'{len(commands)} API commands, {len(messages)} messages and {len(enums)} enums')
