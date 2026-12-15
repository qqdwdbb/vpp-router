#!/usr/bin/env python3
"""Build a boot-only RK3588 board GPT image; never open or write a physical disk.

Preserve the installed Rockchip loader, U-Boot, DTBO and resource images.
Omit legacy kernel/boot/root partitions so distro boot can load extlinux
from a separate FAT partition. The supplied FAT files select eMMC by UUID.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import uuid
import zlib

SECTOR = 512
ENTRY_COUNT = 128
ENTRY_SIZE = 128
ENTRY_SECTORS = ENTRY_COUNT * ENTRY_SIZE // SECTOR
FAT_START = 64 * 1024 * 1024 // SECTOR
FAT_SIZE = 256 * 1024 * 1024 // SECTOR
PREFIX_SIZE = 73728 * SECTOR
BASIC_DATA = 'ebd0a0a2-b9e5-4433-87c0-68b6b72699c7'


def header(current, backup, entries_lba, sectors, disk_guid, entries_crc):
    data = bytearray(SECTOR)
    struct.pack_into('<8sIIIIQQQQ16sQIII', data, 0, b'EFI PART', 0x10000,
                     92, 0, 0, current, backup, 34, sectors - 34,
                     disk_guid.bytes_le, entries_lba, ENTRY_COUNT, ENTRY_SIZE,
                     entries_crc)
    struct.pack_into('<I', data, 16, zlib.crc32(data[:92]))
    return data


def layout(table, total_bytes):
    if total_bytes % SECTOR or total_bytes < (FAT_START + FAT_SIZE + 34) * SECTOR:
        raise ValueError('target size is not sector-aligned or is too small')
    if table['label'] != 'gpt' or table['sectorsize'] != SECTOR:
        raise ValueError('expected a 512-byte-sector GPT source')
    expected = [('uboot', 16384, 8192), ('misc', 24576, 8192),
                ('dtbo', 32768, 8192), ('resource', 40960, 32768)]
    parts = []
    source_guids = {p['uuid'].lower() for p in table['partitions']}
    for source, (name, start, size) in zip(table['partitions'][:4], expected):
        if (source['name'], source['start'], source['size']) != (name, start, size):
            raise ValueError('source partition layout does not match this board')
        parts.append(dict(name=name, start=start, size=size, type=source['type'],
                          uuid=str(uuid.uuid4()), attributes=0))
    if len(parts) != 4:
        raise ValueError('missing source firmware partitions')
    parts.append(dict(name='VPPBOOT', start=FAT_START, size=FAT_SIZE,
                      type=BASIC_DATA, uuid=str(uuid.uuid4()), attributes=4))
    if any(p['uuid'] in source_guids for p in parts):
        raise ValueError('partition GUID collision with the source eMMC')
    return parts


def hash_range(file, start, size):
    file.seek(start)
    digest = hashlib.sha256()
    while size:
        block = file.read(min(size, 1024 * 1024))
        if not block:
            raise ValueError('short image read')
        digest.update(block)
        size -= len(block)
    return digest.hexdigest()


def build(prefix_path, table_path, fat_path, output, total_bytes):
    table = json.loads(Path(table_path).read_text())['partitiontable']
    parts = layout(table, total_bytes)
    prefix = bytearray(Path(prefix_path).read_bytes())
    if len(prefix) != PREFIX_SIZE or prefix[32768:32772] not in (b'RKNS', b'RRNS'):
        raise ValueError('expected the boot prefix installed on this board, with a new IDB header')
    if prefix[8 * 1024 * 1024:8 * 1024 * 1024 + 4] != b'\xd0\x0d\xfe\xed':
        raise ValueError('missing U-Boot FIT at the expected offset')
    with Path(fat_path).open('rb') as fat:
        boot = fat.read(SECTOR)
    if (Path(fat_path).stat().st_size != FAT_SIZE * SECTOR or
            boot[510:512] != b'\x55\xaa' or boot[82:90] != b'FAT32   ' or
            struct.unpack_from('<I', boot, 28)[0] != FAT_START or
            struct.unpack_from('<I', boot, 32)[0] != FAT_SIZE):
        raise ValueError('FAT32 size, signature or hidden-sector offset mismatch')

    # Never inherit a recovery/update request from the original misc partition.
    prefix[24576 * SECTOR:32768 * SECTOR] = bytes(8192 * SECTOR)
    entries = bytearray(ENTRY_COUNT * ENTRY_SIZE)
    for i, p in enumerate(parts):
        struct.pack_into('<16s16sQQQ72s', entries, i * ENTRY_SIZE,
                         uuid.UUID(p['type']).bytes_le, uuid.UUID(p['uuid']).bytes_le,
                         p['start'], p['start'] + p['size'] - 1, p['attributes'],
                         p['name'].encode('utf-16-le'))
    sectors = total_bytes // SECTOR
    disk_guid = uuid.uuid4()
    entries_crc = zlib.crc32(entries)
    protective = bytearray(SECTOR)
    struct.pack_into('<B3sB3sII', protective, 446, 0, b'\x00\x02\x00',
                     0xee, b'\xff\xff\xff', 1, min(sectors - 1, 0xffffffff))
    protective[510:512] = b'\x55\xaa'
    tail_start = (sectors - 1 - ENTRY_SECTORS) * SECTOR
    head_end = (FAT_START + FAT_SIZE) * SECTOR
    # Exclusive creation prevents this builder from opening an existing disk.
    with Path(output).open('x+b') as image:
        image.truncate(total_bytes)
        image.write(prefix)
        image.seek(FAT_START * SECTOR)
        with Path(fat_path).open('rb') as fat:
            while block := fat.read(1024 * 1024):
                image.write(block)
        image.seek(0)
        image.write(protective)
        image.write(header(1, sectors - 1, 2, sectors, disk_guid, entries_crc))
        image.write(entries)
        image.seek(tail_start)
        image.write(entries)
        image.write(header(sectors - 1, 1, sectors - 1 - ENTRY_SECTORS,
                           sectors, disk_guid, entries_crc))
        image.flush()
        ranges = [dict(offset=0, size=head_end,
                       sha256=hash_range(image, 0, head_end)),
                  dict(offset=tail_start, size=total_bytes - tail_start,
                       sha256=hash_range(image, tail_start, total_bytes - tail_start))]
    manifest = dict(total_bytes=total_bytes, disk_guid=str(disk_guid), partitions=parts,
                    write_ranges=ranges, kernel='6.1.57',
                    root_partuuid='66330000-0000-4675-8000-276e00002617',
                    userdata_partuuid='b8530000-0000-471e-8000-1ff800001c58',
                    boot_marker='vpp_boot_source=sd-emmc-baseline',
                    note='Unallocated card sectors are not securely erased. Cold boot unverified.')
    Path(str(output) + '.json').write_text(json.dumps(manifest, indent=2) + '\n')
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--prefix', type=Path, required=True)
    parser.add_argument('--source-table', type=Path, required=True)
    parser.add_argument('--fat-image', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--target-bytes', type=int, required=True)
    args = parser.parse_args()
    result = build(args.prefix, args.source_table, args.fat_image, args.output,
                   args.target_bytes)
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
