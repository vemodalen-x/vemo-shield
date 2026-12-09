"""Atomic, create-only output for reports and packages."""

from contextlib import contextmanager
import os
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import BinaryIO, Iterator


@contextmanager
def pending_output(destination: Path) -> Iterator[BinaryIO]:
    """Publish a completed file atomically without replacing an existing path."""
    if os.path.lexists(destination):
        raise FileExistsError(f"Output already exists: {destination}")
    with NamedTemporaryFile(mode="w+b", dir=destination.parent, prefix=".vemo-shield-", delete=False) as output:
        temporary = Path(output.name)
        try:
            yield output
            output.flush()
            os.fsync(output.fileno())
            output.close()
            if os.name == "nt":
                temporary.rename(destination)
            else:
                os.link(temporary, destination)
        finally:
            output.close()
            temporary.unlink(missing_ok=True)
