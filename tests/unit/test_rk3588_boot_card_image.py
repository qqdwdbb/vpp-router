"""Check the actual boot-image builder's GPT, preserved firmware and boundaries."""
import importlib.util
import json
from pathlib import Path
import struct
import tempfile
import unittest
import uuid
import zlib

SCRIPT = Path(__file__).resolve().parents[2] / 'deploy/boot/build_rk3588_boot_card.py'
spec = importlib.util.spec_from_file_location('boot_card', SCRIPT)
boot = importlib.util.module_from_spec(spec)
spec.loader.exec_module(boot)


class BootImageTests(unittest.TestCase):
    def fixture(self, directory):
        table = dict(label='gpt', sectorsize=512, partitions=[
            dict(name=n, start=s, size=z, type=boot.BASIC_DATA, uuid=str(uuid.uuid4()))
            for n, s, z in [('uboot', 16384, 8192), ('misc', 24576, 8192),
                            ('dtbo', 32768, 8192), ('resource', 40960, 32768)]])
        p = directory/'prefix'
        with p.open('wb') as f:
            f.truncate(boot.PREFIX_SIZE)
            f.seek(32768); f.write(b'RKNS')
            f.seek(8388608); f.write(b'\xd0\x0d\xfe\xedTEST-UBOOT')
            f.seek(24576 * 512); f.write(b'boot-recovery')
            f.seek(32768 * 512); f.write(b'TEST-DTBO')
            f.seek(40960 * 512); f.write(b'RSCE-TEST-RESOURCE')
        (directory/'table').write_text(json.dumps(dict(partitiontable=table)))
        with (directory/'fat').open('wb') as f:
            f.truncate(boot.FAT_SIZE * 512)
            f.seek(28); f.write(struct.pack('<II', boot.FAT_START, boot.FAT_SIZE))
            f.seek(82); f.write(b'FAT32   ')
            f.seek(510); f.write(b'\x55\xaa')
        return table

    def test_both_gpts_and_firmware_preservation(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp); source = self.fixture(p); target = 512 * 1024 * 1024
            result = boot.build(p/'prefix', p/'table', p/'fat', p/'out', target)
            self.assertTrue(set(x['uuid'] for x in result['partitions']).isdisjoint(
                x['uuid'] for x in source['partitions']))
            with (p/'out').open('rb') as f:
                for lba, backup in [(1, target//512-1), (target//512-1, 1)]:
                    f.seek(lba*512); header = bytearray(f.read(512))
                    self.assertEqual(header[:8], b'EFI PART')
                    self.assertEqual(struct.unpack_from('<QQ', header, 24), (lba, backup))
                    crc, = struct.unpack_from('<I', header, 16)
                    struct.pack_into('<I', header, 16, 0)
                    self.assertEqual(zlib.crc32(header[:92]), crc)
                    table_lba, count, size, table_crc = struct.unpack_from('<QIII', header, 72)
                    f.seek(table_lba*512); entries = f.read(count*size)
                    self.assertEqual(zlib.crc32(entries), table_crc)
                    self.assertEqual(struct.unpack_from('<QQQ', entries, 4*128+32),
                                     (boot.FAT_START, boot.FAT_START+boot.FAT_SIZE-1, 4))
                    self.assertEqual(entries[5*128:], bytes(123*128))
                for offset, value in [(32768, b'RKNS'), (8388612, b'TEST-UBOOT'),
                                      (32768*512, b'TEST-DTBO'), (40960*512, b'RSCE-TEST-RESOURCE')]:
                    f.seek(offset); self.assertEqual(f.read(len(value)), value)
                f.seek(24576*512); self.assertEqual(f.read(8192*512), bytes(8192*512))
                for region in result['write_ranges']:
                    self.assertEqual(boot.hash_range(f, region['offset'], region['size']), region['sha256'])
            with self.assertRaises(FileExistsError):
                boot.build(p/'prefix', p/'table', p/'fat', p/'out', target)

    def test_rejects_unknown_layout_and_small_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp); table = self.fixture(p)
            with self.assertRaises(ValueError):
                boot.layout(table, 128*1024*1024)
            table['partitions'][0]['start'] = 2048
            with self.assertRaises(ValueError):
                boot.layout(table, 512*1024*1024)


if __name__ == '__main__':
    unittest.main()
