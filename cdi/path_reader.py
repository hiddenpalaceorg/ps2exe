import io
import logging
import math
from os.path import basename

from common.iso_path_reader.methods.base import IsoPathReader

LOGGER = logging.getLogger(__name__)


class CdiPathReader(IsoPathReader):
    volume_type = "cdi"

    def get_root_dir(self):
        return self.iso.path_tbl

    def iso_iterator(self, base_dir, recursive=False, include_dirs=False):
        for directory in base_dir:
            for file in directory.contents:
                if file.name == b"\x00" or file.name == b"\x01":
                    continue

                if file.attributes.directory and not include_dirs:
                    continue

                dir_name = b"/" + directory.name
                if directory.name == b"\x00" or directory.name == b"\x01":
                    dir_name = b""

                file.path = (dir_name + b"/" + file.name).decode()
                yield file
            if not recursive:
                break

    def get_file(self, path):
        file_basename = basename(path)
        if not isinstance(file_basename, bytes):
            file_basename = file_basename.encode()
        for file in self.iso_iterator(self.get_root_dir(), recursive=True):
            if file.name == file_basename:
                return file

    def _block_count(self, file):
        # File sizes count every block as 2048 bytes, even Form 2 ones
        count = math.ceil(file.size / 2048)
        # Some discs count the size of their last file in 2352 byte blocks,
        # which would make it run past the end of the volume
        blocks_to_volume_end = self.get_pvd().volume_size - file.first_lbn
        if blocks_to_volume_end > 0:
            count = min(count, blocks_to_volume_end)
        return count

    def _blocks(self, file):
        size_left = file.size
        for lbn in range(file.first_lbn, file.first_lbn + self._block_count(file)):
            try:
                block = self.iso.block(lbn)
            except IndexError:
                block = None
            if block is not None and block.subheader.form2:
                yield block, block.data_size
            else:
                yield block, min(2048, size_left)
            size_left -= 2048

    def get_file_size(self, file):
        return sum(length for _, length in self._blocks(file))

    def open_file(self, file):
        f = io.BytesIO()
        for block, length in self._blocks(file):
            if block is None:
                break
            f.write(block.data[0:length])
        f.seek(0)
        return f

    def get_file_path(self, file):
        if hasattr(file, "path"):
            return file.path
        return file.name

    def get_file_date(self, file):
        return file.creation_date

    def get_file_hash(self, file, algo):
        hash = algo()
        size_read = 0
        for block, length in self._blocks(file):
            if block is None:
                break
            hash.update(block.data[0:length])
            size_read += length

        size = self.get_file_size(file)
        if size and not size_read:
            LOGGER.warning("File %s out of iso range", self.get_file_path(file))
            return None, size
        if size_read != size:
            LOGGER.warning("File %s partially out of iso range. Read %d bytes out of %d bytes",
                           self.get_file_path(file), size_read, size)
        return hash, size - size_read

    def get_file_sector(self, file):
        return file.first_lbn

    def is_directory(self, file):
        return file.flags & file.FLAG_DIRECTORY

    def get_pvd(self):
        return self.iso.disclabels[0]

    def get_pvd_info(self):
        disclabel = self.get_pvd()

        return {
            "system_identifier": disclabel.system_id.decode(),
            "volume_identifier": disclabel.volume_id.decode(),
            "volume_set_identifier": disclabel.album_id.decode(),
            "volume_creation_date": disclabel.creation_date,
            "volume_modification_date": disclabel.mod_date,
            "volume_expiration_date": disclabel.exp_date,
            "volume_effective_date": disclabel.effective_date,
        }
