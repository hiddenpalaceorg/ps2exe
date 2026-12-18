"""
Reader for GameCube and Wii disc images in WIA and RVZ format.

https://github.com/dolphin-emu/dolphin/blob/master/docs/WiaAndRvz.md
"""
import bisect
import bz2
import logging
import lzma
import struct
from collections import OrderedDict
from dataclasses import dataclass
from hashlib import sha1

import numba
import numpy as np

from utils.files import AccessBySliceFile, MmapWrapper, MmappedFile
from utils.structs import Struct

try:
    import zstandard
except ImportError:
    zstandard = None

LOGGER = logging.getLogger(__name__)

WIA_MAGIC = b"WIA\x01"
RVZ_MAGIC = b"RVZ\x01"

COMPRESSION_NONE = 0
COMPRESSION_PURGE = 1
COMPRESSION_BZIP2 = 2
COMPRESSION_LZMA = 3
COMPRESSION_LZMA2 = 4
COMPRESSION_ZSTD = 5

COMPRESSION_NAMES = {
    COMPRESSION_NONE: "none",
    COMPRESSION_PURGE: "purge",
    COMPRESSION_BZIP2: "bzip2",
    COMPRESSION_LZMA: "lzma",
    COMPRESSION_LZMA2: "lzma2",
    COMPRESSION_ZSTD: "zstd",
}

BLOCK_HEADER_SIZE = 0x400
BLOCK_DATA_SIZE = 0x7C00
BLOCK_TOTAL_SIZE = BLOCK_HEADER_SIZE + BLOCK_DATA_SIZE
BLOCKS_PER_GROUP = 64
GROUP_TOTAL_SIZE = BLOCK_TOTAL_SIZE * BLOCKS_PER_GROUP
GROUP_DATA_SIZE = BLOCK_DATA_SIZE * BLOCKS_PER_GROUP

SHA1_SIZE = 20
EXCEPTION_SIZE = 2 + SHA1_SIZE

# RVZ stores the seed for Nintendo's lagged Fibonacci generator in place of disc padding
LFG_K = 521
LFG_J = 32
LFG_SEED_WORDS = 17
SEED_SIZE = LFG_SEED_WORDS * 4
LFG_STATE_BYTES = LFG_K * 4

PARTITION_ENTRY_SIZE = 0x30
PARTITION_KEY_SIZE = 0x10

GROUP_CACHE_SIZE = 32


class WiaException(Exception):
    pass


class WiaTruncated(WiaException):
    pass


@dataclass
class WiaHeader1(Struct):
    magic: bytes = b""
    version: int = 0
    version_compatible: int = 0
    header_2_size: int = 0
    header_2_hash: bytes = b""
    iso_file_size: int = 0
    wia_file_size: int = 0
    header_1_hash: bytes = b""

    struct = struct.Struct(">4sIII20sQQ20s")


@dataclass
class WiaHeader2(Struct):
    disc_type: int = 0
    compression: int = 0
    compression_level: int = 0
    chunk_size: int = 0
    disc_header: bytes = b""
    number_of_partition_entries: int = 0
    partition_entry_size: int = 0
    partition_entries_offset: int = 0
    partition_entries_hash: bytes = b""
    number_of_raw_data_entries: int = 0
    raw_data_entries_offset: int = 0
    raw_data_entries_size: int = 0
    number_of_group_entries: int = 0
    group_entries_offset: int = 0
    group_entries_size: int = 0
    compressor_data_size: int = 0
    compressor_data: bytes = b""

    struct = struct.Struct(">IIiI128sIIQ20sIQIIQIB7s")


@dataclass
class PartitionDataEntry(Struct):
    first_sector: int = 0
    number_of_sectors: int = 0
    group_index: int = 0
    number_of_groups: int = 0

    struct = struct.Struct(">IIII")


@dataclass
class RawDataEntry(Struct):
    data_offset: int = 0
    data_size: int = 0
    group_index: int = 0
    number_of_groups: int = 0

    struct = struct.Struct(">QQII")


class WiaPartition:
    def __init__(self, key, data_entries):
        self.key = key
        self.data_entries = data_entries
        self.first_sector = data_entries[0].first_sector

    @classmethod
    def unpack(cls, data):
        # The partition entry size varies by format version
        data = data[:PARTITION_ENTRY_SIZE].ljust(PARTITION_ENTRY_SIZE, b"\x00")
        entries = PartitionDataEntry.struct.iter_unpack(data[PARTITION_KEY_SIZE:])
        return cls(data[:PARTITION_KEY_SIZE], [PartitionDataEntry(*entry) for entry in entries])

    @property
    def data_offset(self):
        return self.first_sector * BLOCK_TOTAL_SIZE


@numba.jit(nopython=True, cache=True)
def _lfg_advance(state):
    for i in range(LFG_J):
        state[i] ^= state[i + LFG_K - LFG_J]
    for i in range(LFG_J, LFG_K):
        state[i] ^= state[i - LFG_J]


@numba.jit(nopython=True, cache=True)
def _lfg_expand_seed(state):
    for i in range(LFG_SEED_WORDS, LFG_K):
        j = i - LFG_SEED_WORDS
        state[i] = (state[j] << 23) ^ (state[j + 1] >> 9) ^ state[i - 1]


@numba.jit(nopython=True, cache=True)
def _lfg_emit(state, offset, out):
    # The seed covers the whole block, but a run can start partway through it
    while offset >= LFG_STATE_BYTES:
        _lfg_advance(state)
        offset -= LFG_STATE_BYTES

    state_bytes = state.view(np.uint8)
    written = 0
    while written < out.size:
        n = min(out.size - written, LFG_STATE_BYTES - offset)
        out[written:written + n] = state_bytes[offset:offset + n]
        written += n
        offset += n
        if offset == LFG_STATE_BYTES:
            _lfg_advance(state)
            offset = 0


def _lfg_state(seed):
    state = np.zeros(LFG_K, dtype=np.uint32)
    state[:LFG_SEED_WORDS] = np.frombuffer(seed, dtype=">u4", count=LFG_SEED_WORDS)
    _lfg_expand_seed(state)

    # Nintendo's generator shifts by 18 instead of 16 when extracting the second byte
    state[:] = (state & 0xFF00FFFF) | ((state >> 2) & 0x00FF0000)
    state.byteswap(inplace=True)

    for _ in range(4):
        _lfg_advance(state)
    return state


def _rvz_unpack(src, data_offset, out_size):
    out = np.empty(out_size, dtype=np.uint8)
    src_array = np.frombuffer(src, dtype=np.uint8)
    written = 0
    pos = 0

    while written < out_size:
        if pos + 4 > len(src):
            raise WiaException("RVZ packed data ended before the group was filled")
        size, = struct.unpack_from(">I", src, pos)
        pos += 4
        junk = size & 0x80000000
        size &= 0x7FFFFFFF
        n = min(size, out_size - written)

        if junk:
            if pos + SEED_SIZE > len(src):
                raise WiaException("RVZ packed data ended inside a PRNG seed")
            state = _lfg_state(src[pos:pos + SEED_SIZE])
            pos += SEED_SIZE
            offset = (data_offset + written) % BLOCK_TOTAL_SIZE
            _lfg_emit(state, offset, out[written:written + n])
        else:
            if pos + n > len(src):
                raise WiaException("RVZ packed data ended inside a literal run")
            out[written:written + n] = src_array[pos:pos + n]
            pos += size

        written += n

    return out.tobytes()


def _purge_decompress(data, out_size):
    # PURGE omits zero-filled ranges and appends a SHA-1 after the last segment
    out = bytearray(out_size)
    pos = 0
    end = len(data) - SHA1_SIZE
    while pos + 8 <= end:
        offset, size = struct.unpack_from(">II", data, pos)
        pos += 8
        if offset + size > out_size or pos + size > end:
            raise WiaException("PURGE segment runs past the end of the group")
        out[offset:offset + size] = data[pos:pos + size]
        pos += size
    return bytes(out)


def _skip_exception_lists(data, count, align):
    pos = 0
    for _ in range(count):
        if pos + 2 > len(data):
            raise WiaException("Truncated hash exception list")
        exceptions, = struct.unpack_from(">H", data, pos)
        pos += 2 + exceptions * EXCEPTION_SIZE
    if align:
        pos = (pos + 3) & ~3
    if pos > len(data):
        raise WiaException("Truncated hash exception list")
    return pos


class WiaFile(AccessBySliceFile):
    """Raw reads stop at Wii partition data. Use read_partition() for decrypted data."""

    def __init__(self, fp, file_name=None):
        super().__init__()
        if not isinstance(fp, MmapWrapper):
            self.mmap = MmappedFile(fp)
        else:
            self.mmap = fp
        self.name = file_name or getattr(fp, "name", "")
        self.starting_sector = 0
        self.truncated = False
        self.hash_mismatch = False
        self._warned_encrypted_read = False
        self._group_cache = OrderedDict()

        self._parse_header()
        self._parse_entries()

        actual_size = len(self.mmap)
        if actual_size < self.header_1.wia_file_size:
            LOGGER.warning("%s: file is %d bytes but its header declares %d; the dump is incomplete",
                           self.name, actual_size, self.header_1.wia_file_size)

    def _verify_hash(self, name, data, expected):
        # Keep scanning damaged dumps even if the metadata hash doesn't match
        if sha1(data).digest() != expected:
            LOGGER.warning("%s: %s SHA-1 mismatch", self.name, name)
            self.hash_mismatch = True

    def _parse_header(self):
        header_1_size = WiaHeader1.struct.size
        raw = self.mmap[0:header_1_size]
        self.header_1 = WiaHeader1.unpack(raw)

        if self.header_1.magic not in (WIA_MAGIC, RVZ_MAGIC):
            raise WiaException(f"Not a WIA or RVZ file (magic {self.header_1.magic!r})")
        self.rvz = self.header_1.magic == RVZ_MAGIC
        self._verify_hash("header 1", raw[:-SHA1_SIZE], self.header_1.header_1_hash)

        # Hash the full stored header before adjusting for version differences
        header_2_size = WiaHeader2.struct.size
        raw = self.mmap[header_1_size:header_1_size + self.header_1.header_2_size]
        self._verify_hash("header 2", raw, self.header_1.header_2_hash)
        self.header_2 = WiaHeader2.unpack(raw[:header_2_size].ljust(header_2_size, b"\x00"))

        self.iso_file_size = self.header_1.iso_file_size
        self.compression = self.header_2.compression
        self.chunk_size = self.header_2.chunk_size
        self.disc_header = self.header_2.disc_header
        self.compressor_data = self.header_2.compressor_data[:self.header_2.compressor_data_size]

        if self.compression not in COMPRESSION_NAMES:
            raise WiaException(f"Unsupported compression type {self.compression}")
        if self.rvz and self.compression == COMPRESSION_PURGE:
            raise WiaException("PURGE compression is not valid in RVZ files")
        if self.compression == COMPRESSION_ZSTD and zstandard is None:
            raise WiaException("The zstandard module is required for Zstandard compression")

        self._filters = self._build_lzma_filters()

        if not self.chunk_size:
            raise WiaException("Chunk size is zero")
        if self.chunk_size % GROUP_TOTAL_SIZE:
            # RVZ also allows powers of two down to 32 KiB
            is_power_of_two = not self.chunk_size & (self.chunk_size - 1)
            if not (self.rvz and self.chunk_size >= BLOCK_TOTAL_SIZE and is_power_of_two):
                raise WiaException(f"Invalid chunk size {self.chunk_size:#x}")

        LOGGER.debug("%s: %s, disc type %d, %s compression, chunk size %#x", self.name,
                     "RVZ" if self.rvz else "WIA", self.header_2.disc_type,
                     COMPRESSION_NAMES[self.compression], self.chunk_size)

    def _build_lzma_filters(self):
        if self.compression == COMPRESSION_LZMA:
            if len(self.compressor_data) != 5:
                raise WiaException("LZMA compressor data must be 5 bytes")
            prop, dict_size = struct.unpack("<BI", self.compressor_data)
            if prop >= 9 * 5 * 5:
                raise WiaException(f"Invalid LZMA properties byte {prop:#x}")
            prop, lc = divmod(prop, 9)
            pb, lp = divmod(prop, 5)
            return [{"id": lzma.FILTER_LZMA1, "lc": lc, "pb": pb, "lp": lp, "dict_size": dict_size}]
        if self.compression == COMPRESSION_LZMA2:
            if len(self.compressor_data) != 1:
                raise WiaException("LZMA2 compressor data must be 1 byte")
            prop = self.compressor_data[0]
            if prop > 40:
                raise WiaException(f"Invalid LZMA2 dictionary size property {prop}")
            dict_size = 0xFFFFFFFF if prop == 40 else (2 | (prop & 1)) << (prop // 2 + 11)
            return [{"id": lzma.FILTER_LZMA2, "dict_size": dict_size}]
        return None

    def _parse_entries(self):
        header = self.header_2
        entry_size = header.partition_entry_size
        entries_size = header.number_of_partition_entries * entry_size
        offset = header.partition_entries_offset
        entries_raw = self.mmap[offset:offset + entries_size]
        if len(entries_raw) < entries_size:
            raise WiaException("Truncated partition entries")
        self._verify_hash("partition entries", entries_raw, header.partition_entries_hash)

        self.partitions = [
            WiaPartition.unpack(entries_raw[i * entry_size:(i + 1) * entry_size])
            for i in range(header.number_of_partition_entries)
        ]

        raw_data = self._read_metadata(header.raw_data_entries_offset, header.raw_data_entries_size,
                                       header.number_of_raw_data_entries * RawDataEntry.struct.size)
        self.raw_data_entries = [RawDataEntry(*entry) for entry in RawDataEntry.struct.iter_unpack(raw_data)]

        group_entry_size = 12 if self.rvz else 8
        groups = self._read_metadata(header.group_entries_offset, header.group_entries_size,
                                     header.number_of_group_entries * group_entry_size)
        self.group_entries = np.frombuffer(groups, dtype=">u4").reshape(-1, group_entry_size // 4)

        self._index_entries()

    def _index_entries(self):
        # bisect_right finds the first entry ending after the requested offset
        entries = []
        for i, partition in enumerate(self.partitions):
            for data_entry in partition.data_entries:
                if data_entry.number_of_sectors:
                    end = (data_entry.first_sector + data_entry.number_of_sectors) * BLOCK_TOTAL_SIZE
                    entries.append((end, True, i))
        for i, entry in enumerate(self.raw_data_entries):
            if entry.data_size:
                entries.append((entry.data_offset + entry.data_size, False, i))
        entries.sort()
        self._entry_ends = [entry[0] for entry in entries]
        self._entries = entries

    def _read_metadata(self, offset, compressed_size, decompressed_size):
        raw = self.mmap[offset:offset + compressed_size]
        data = self._decompress(self.compression, raw, decompressed_size)
        if len(data) < decompressed_size:
            raise WiaException(
                f"Metadata at {offset:#x} decompressed to {len(data)} bytes, expected {decompressed_size}")
        return data[:decompressed_size]

    def _decompress(self, compression, data, out_size):
        if compression == COMPRESSION_NONE:
            return data
        if compression == COMPRESSION_PURGE:
            return _purge_decompress(data, out_size)
        if compression == COMPRESSION_BZIP2:
            return bz2.BZ2Decompressor().decompress(data)
        if compression in (COMPRESSION_LZMA, COMPRESSION_LZMA2):
            return lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=self._filters).decompress(data)
        if compression == COMPRESSION_ZSTD:
            return zstandard.ZstdDecompressor().decompressobj().decompress(data)
        raise WiaException(f"Unsupported compression type {compression}")

    def _read_group(self, group_index, group_size, exception_lists, data_offset):
        cached = self._group_cache.get(group_index)
        if cached is not None:
            self._group_cache.move_to_end(group_index)
            return cached

        data = self._decode_group(group_index, group_size, exception_lists, data_offset)
        self._group_cache[group_index] = data
        if len(self._group_cache) > GROUP_CACHE_SIZE:
            self._group_cache.popitem(last=False)
        return data

    def _decode_group(self, group_index, group_size, exception_lists, data_offset):
        if group_index >= len(self.group_entries):
            raise WiaException(f"Group index {group_index} out of range")
        entry = self.group_entries[group_index]
        offset = int(entry[0]) * 4
        data_size = int(entry[1])
        packed_size = 0
        compression = self.compression
        if self.rvz:
            packed_size = int(entry[2])
            if not data_size & 0x80000000:
                compression = COMPRESSION_NONE
            data_size &= 0x7FFFFFFF

        if not data_size:
            return bytes(group_size)

        raw = self.mmap[offset:offset + data_size]
        if len(raw) < data_size:
            raise WiaTruncated(f"{self.name}: group {group_index} at {offset:#x} runs past the end of the file")

        # NONE and PURGE store the exception lists separately, padded to a 4-byte boundary
        separate_lists = compression in (COMPRESSION_NONE, COMPRESSION_PURGE)
        if exception_lists and separate_lists:
            raw = raw[_skip_exception_lists(raw, exception_lists, align=True):]

        data = self._decompress(compression, raw, packed_size or group_size)
        if exception_lists and not separate_lists:
            data = data[_skip_exception_lists(data, exception_lists, align=False):]

        if packed_size:
            return _rvz_unpack(data, data_offset, group_size)
        if len(data) < group_size:
            raise WiaException(f"Group {group_index} decompressed to {len(data)} bytes, expected {group_size}")
        return data

    def _read_from_groups(self, entry, offset, out, partition=None):
        if partition is None:
            data_offset = entry.data_offset
            data_size = entry.data_size
            # Raw groups start on a sector boundary even when the entry starts at 0x80
            skipped = data_offset % BLOCK_TOTAL_SIZE
            chunk_size = self.chunk_size
            exception_lists = 0
        else:
            data_offset = (entry.first_sector - partition.first_sector) * BLOCK_DATA_SIZE
            data_size = entry.number_of_sectors * BLOCK_DATA_SIZE
            skipped = 0
            chunk_size = self.chunk_size * BLOCK_DATA_SIZE // BLOCK_TOTAL_SIZE
            exception_lists = max(1, chunk_size // GROUP_DATA_SIZE)

        if not data_offset <= offset < data_offset + data_size:
            return 0

        pos = offset - data_offset + skipped
        data_size += skipped
        written = 0
        while pos < data_size and written < len(out):
            i, offset_in_group = divmod(pos, chunk_size)
            if i >= entry.number_of_groups:
                break
            group_offset = i * chunk_size
            group_size = min(chunk_size, data_size - group_offset)
            n = min(group_size - offset_in_group, len(out) - written)
            data = self._read_group(entry.group_index + i, group_size, exception_lists, group_offset)
            out[written:written + n] = data[offset_in_group:offset_in_group + n]
            written += n
            pos += n
        return written

    def _read_decrypted(self, partition_index, offset, size):
        partition = self.partitions[partition_index]
        out = memoryview(bytearray(size))
        written = 0
        for entry in partition.data_entries:
            if written == size:
                break
            written += self._read_from_groups(entry, offset + written, out[written:], partition)

        if written < size:
            LOGGER.warning("%s: no data for partition %d at offset %#x, filling %d bytes with zeros",
                           self.name, partition_index, offset + written, size - written)
        return bytes(out)

    def _mark_truncated(self, error):
        if not self.truncated:
            LOGGER.warning("%s", error)
        self.truncated = True

    def _read(self, offset, size):
        out = memoryview(bytearray(size))
        written = 0

        if offset < len(self.disc_header):
            written = min(len(self.disc_header) - offset, size)
            out[:written] = self.disc_header[offset:offset + written]

        while written < size:
            pos = offset + written
            index = bisect.bisect_right(self._entry_ends, pos)
            if index >= len(self._entries):
                LOGGER.warning("%s: %d bytes at offset %#x are past the last data entry",
                               self.name, size - written, pos)
                break

            end, is_partition, entry_index = self._entries[index]
            if is_partition:
                if not self._warned_encrypted_read:
                    LOGGER.debug("%s: raw read stopped at Wii partition data at %#x", self.name, pos)
                    self._warned_encrypted_read = True
                break

            entry = self.raw_data_entries[entry_index]
            try:
                n = self._read_from_groups(entry, pos, out[written:])
            except WiaTruncated as e:
                self._mark_truncated(e)
                break

            if not n:
                n = min(end - pos, size - written)
                LOGGER.warning("%s: no data at offset %#x, filling %d bytes with zeros", self.name, pos, n)
            written += n

        return bytes(out[:written])

    def get_partition_index(self, partition_data_offset):
        for i, partition in enumerate(self.partitions):
            if partition.data_offset == partition_data_offset:
                return i
        return None

    def get_partition_key(self, partition_index):
        return self.partitions[partition_index].key

    def read_partition(self, partition_index, offset, size):
        """Offsets count only the 0x7C00 data bytes in each decrypted Wii block."""
        try:
            return self._read_decrypted(partition_index, offset, size)
        except WiaTruncated as e:
            self._mark_truncated(e)
            return b""

    def __getitem__(self, item):
        if isinstance(item, slice):
            start = item.start or 0
            stop = self.iso_file_size if item.stop is None else item.stop
            start = max(0, min(start, self.iso_file_size))
            stop = max(start, min(stop, self.iso_file_size))
            data = self._read(start, stop - start)
            if item.step is not None:
                return data[::item.step]
            return data
        if 0 <= item < self.iso_file_size:
            return self._read(item, 1)[0]
        raise IndexError("WiaFile index out of range")

    def length(self):
        return self.iso_file_size

    __len__ = length

    def close(self):
        self._group_cache.clear()
        self.mmap.close()
