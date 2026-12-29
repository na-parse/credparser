'''
Worker process for the concurrent seed tests

Kept apart from the tests as spawned processes import the module that defines
their target, and importing test_credparser deletes the shared test seed.
'''
import os
from pathlib import Path

from credparser.seed import MasterSeed


def deny_link(*args, **kwargs) -> None:
    ''' Stand-in for os.link on a filesystem without hard link support '''
    raise PermissionError('hard links not supported')


def init_seed_worker(seed_path: Path, mode: str, barrier, results) -> None:
    ''' Initialize a seed in step with other processes, report what was read '''
    try:
        if mode == 'no_link':
            os.link = deny_link
        barrier.wait(timeout=30)
        results.put(MasterSeed(allow_init=True, seed_path=seed_path).seed)
    except Exception as e:
        results.put(repr(e))
