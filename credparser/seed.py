'''
credparser / seed.py

Provider for the master key seed
'''
import logging
import os
import secrets
import stat
import tempfile
import time
from pathlib import Path
from .errors import InitFailure

_logger = logging.getLogger(__name__)

# Size of a generated seed, and the minimum accepted when reading one
_SEED_LENGTH = 1024

# Seconds to wait for another process to finish writing a short seed file
_SHORT_SEED_WAIT = 1.0


class MasterSeed():
    def __init__(self, allow_init: bool, seed_path: Path):
        '''
        Verify seed exists and can be read, otherwise initialize a new value.

        Note that decode operations are dependent on a master seed pre-existing
          so attempts to decode without an existing seed will raise
          as an InitFailure exception
        '''
        try:
            self._allow_init = bool(allow_init)
            self.seed_path = Path(seed_path)
            _logger.debug(
                f'MasterSeed init: path={self.seed_path}, allow_init={allow_init}'
            )

            if self.seed_path.exists():
                _logger.debug(f'Seed file exists: {self.seed_path}')
                # Verify that the seed data can be read
                _ = self.seed
                return

            _logger.debug(f'Seed file not found: {self.seed_path}')
            # Seed is not available
            if not allow_init:
                errmsg = (
                    f'Unable to initialize, master seed file not found: '
                    f'{str(self.seed_path)}'
                )
                raise InitFailure(errmsg)

            # Create a new seed
            self._create_credparser_dir()
            self._create_seed_file()

        except InitFailure:
            raise
        except Exception as e:
            raise InitFailure(f"Unexpected error during seed initialization: {e}")

    def __str__(self):
        return f'MasterSeed(seed_path={str(self.seed_path)})'

    def __repr__(self):
        return (
            f'MasterSeed(allow_init={self._allow_init}, '
            f'seed_path={str(self.seed_path)})'
        )


    @property
    def seed(self) -> bytes:
        '''
        Read and return the master_seed value as bytes

        Raises InitFailure if the seed is shorter than _SEED_LENGTH
        '''
        _logger.debug(f'Reading seed from {self.seed_path}')
        try:
            deadline = time.monotonic() + _SHORT_SEED_WAIT
            while True:
                with open(self.seed_path, 'rb') as f:
                    seed_data = f.read()
                if len(seed_data) >= _SEED_LENGTH:
                    break
                # Another process may still be writing the seed, see
                # _write_seed_exclusive()
                if time.monotonic() >= deadline:
                    raise InitFailure(
                        f'Invalid seed file {self.seed_path}: '
                        f'{len(seed_data)} bytes, minimum is {_SEED_LENGTH}'
                    )
                time.sleep(0.01)
            _logger.debug(f'Seed read successfully, {len(seed_data)} bytes')
            return bytes(seed_data)

        except (OSError, PermissionError) as e:
            raise InitFailure(f"Failed to read seed file {self.seed_path}: {e}")


    def _create_credparser_dir(self) -> None:
        ''' Create the credparse seed storage directory '''
        # Get the parent (dir) for the master_seed file as a Path()
        seed_dir = Path(self.seed_path).parent
        _logger.debug(f'Creating seed directory: {seed_dir}')
        try:
            os.makedirs(seed_dir, mode=0o700, exist_ok=True)
            # Verify permissions in case directory already existed
            current_mode = stat.S_IMODE(os.stat(seed_dir).st_mode)
            if current_mode != 0o700:
                _logger.debug(
                    f'Adjusting directory permissions from {oct(current_mode)} to 0o700'
                )
                os.chmod(seed_dir, 0o700)
            _logger.debug(f'Seed directory ready: {seed_dir}')
        except (OSError, PermissionError) as e:
            errmsg = f"Failed to create/secure directory {str(seed_dir)}: {e}"
            raise InitFailure(errmsg)

    def _create_seed_file(self) -> None:
        '''
        Create the credparse master seed file

        Another process may be creating the same seed. The first one to publish
          wins and an existing seed is never replaced, as that would orphan any
          credential strings already encoded with it.
        '''
        # Resolve symlinks: write to the target rather than replace the link
        seed_path = Path(os.path.realpath(self.seed_path))
        _logger.warning(f'Initializing new master seed: {seed_path}')
        try:
            _logger.debug(f'Generating {_SEED_LENGTH} bytes of random seed data')
            seed_data = secrets.token_bytes(_SEED_LENGTH)
            try:
                self._publish_seed(seed_path, seed_data)
            except FileExistsError:
                _logger.debug(f'Seed created by another process: {seed_path}')
                # Verify that the seed data can be read
                _ = self.seed
                return
            _logger.debug(f'Seed file created successfully: {seed_path}')

        except (OSError, PermissionError) as e:
            raise InitFailure(f"Failed to create/secure seed file {seed_path}: {e}")

    def _publish_seed(self, seed_path: Path, seed_data: bytes) -> None:
        '''
        Write the complete seed to a temp file, then hard link it into place

        os.link() raises FileExistsError if seed_path exists. Do not swap it for
          os.replace(), which would overwrite a seed that is already in use.
        '''
        # mkstemp creates the file as 0o600, regardless of umask
        fd, tmp_path = tempfile.mkstemp(dir=seed_path.parent, prefix='.master.seed.')
        try:
            with os.fdopen(fd, 'wb') as f:
                f.write(seed_data)
                f.flush()
                os.fsync(f.fileno())
            try:
                os.link(tmp_path, seed_path)
            except FileExistsError:
                raise
            except (OSError, AttributeError) as e:
                # Not every filesystem or platform supports hard links
                _logger.debug(f'Hard link failed, using exclusive create: {e}')
                self._write_seed_exclusive(seed_path, seed_data)
        finally:
            try:
                os.unlink(tmp_path)
            except OSError as e:
                _logger.warning(f'Unable to remove temp seed file {tmp_path}: {e}')

    def _write_seed_exclusive(self, seed_path: Path, seed_data: bytes) -> None:
        '''
        Write the seed directly, raises FileExistsError if seed_path exists

        Never overwrites a seed, but unlike a hard link the file is visible
          while still incomplete. The seed property waits for the write to land.
        '''
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_BINARY', 0)
        fd = os.open(seed_path, flags, 0o600)
        try:
            with os.fdopen(fd, 'wb') as f:
                f.write(seed_data)
        except OSError:
            # Don't leave a truncated seed for later runs to pick up
            os.unlink(seed_path)
            raise
