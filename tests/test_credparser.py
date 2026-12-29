'''
Test suite for the credparser module
'''
import pytest

from credparser import CredParser
from credparser import mutators
from credparser import seed as seed_module
from credparser.errors import *
from credparser.config import CredParserConfig, load_config, config
from credparser.seed import MasterSeed
from .seed_worker import deny_link, init_seed_worker
from pathlib import Path
import multiprocessing
import os
import secrets
import shutil
import threading

# Set a test-specific path for the master_seed file
TEST_SEED_PATH = Path(__file__).parent.parent / 'test_.credparser' / 'master.seed'
# Make sure test dir isn't left over from previous runs
if TEST_SEED_PATH.parent.exists():
    shutil.rmtree(TEST_SEED_PATH.parent)


def test_credparser_decode_fail_with_no_master():
    # Make sure a decode with no master.seed file fails
    if TEST_SEED_PATH.parent.exists():
        shutil.rmtree(TEST_SEED_PATH.parent)
    with pytest.raises(InitFailure):
        # Verify that decdode refuses to run if master.seed is missing
        parser = CredParser(credentials="credential-string", seed_path=TEST_SEED_PATH)
        

def test_credparser_init_username_password():
    parser = CredParser(username="user", password="password", seed_path=TEST_SEED_PATH)
    assert parser.username == "user"
    assert parser.password == "password"
    assert parser.credentials is not None

def test_credparser_init_empty_username():
    parser = CredParser(username="", password="password", seed_path=TEST_SEED_PATH)
    assert parser.username == ""
    assert parser.password == "password"
    assert parser.credentials is not None

def test_credparser_init_empty_password():
    parser = CredParser(username="user", password="", seed_path=TEST_SEED_PATH)
    assert parser.username == "user"
    assert parser.password == ""
    assert parser.credentials is not None

def test_credparser_init_empty_username_and_password():
    parser = CredParser(username="", password="", seed_path=TEST_SEED_PATH)
    assert parser.username == ""
    assert parser.password == ""
    assert parser.credentials is not None


def test_credparser_load_credentials():
    parser1 = CredParser(username="user", password="password", seed_path=TEST_SEED_PATH)
    encoded_creds = parser1.credentials
    parser2 = CredParser(seed_path=TEST_SEED_PATH)
    parser2.load(encoded_creds)
    assert parser2.username == "user"
    assert parser2.password == "password"

def test_credparser_reset_credentials():
    parser = CredParser(username="user", password="password", seed_path=TEST_SEED_PATH)
    original_credentials = parser.credentials
    parser.reset(username="newuser", password="newpassword")
    assert parser.username == "newuser"
    assert parser.password == "newpassword"
    assert parser.credentials != original_credentials

def test_credparser_init_no_args():
    parser = CredParser()
    assert parser.username is None
    assert parser.password is None


def test_credparser_custom_config():
    cfg = load_config(config_file=Path(__file__).parent / 'dot_config_test_good')
    assert cfg.salt_len == 20
    assert cfg.max_hash_rounds == 56
    assert cfg.min_hash_rounds == 12

def test_credparser_config_file_missing():
    cfg = load_config(config_file=Path(__file__) / 'bad_file_path')
    assert cfg.salt_len is not None
    assert cfg.max_hash_rounds is not None
    assert cfg.min_hash_rounds is not None


def test_credparser_init_invalid_credentials():
    with pytest.raises(DecodeFailure):
        CredParser(credentials="invalid-base64-string", seed_path=TEST_SEED_PATH)


def test_credparser_init_username_only_fails():
    with pytest.raises(UsageError):
        CredParser(username="user", seed_path=TEST_SEED_PATH)


def test_credparser_init_password_only_fails():
    with pytest.raises(UsageError):
        CredParser(password="password", seed_path=TEST_SEED_PATH)


def test_credparser_init_both_creds_and_user_pass_fails():
    with pytest.raises(UsageError):
        CredParser(
            username="user", 
            password="password", 
            credentials="abc", 
            seed_path=TEST_SEED_PATH
        )

def test_credparser_username_too_long_fails():
    with pytest.raises(UsageError):
        CredParser(
            username="a" * 256, 
            password="password", 
            seed_path=TEST_SEED_PATH
        )

def test_credparser_username_max_length():
    parser = CredParser(username="a" * 255, password="password", seed_path=TEST_SEED_PATH)
    assert len(parser.username) == 255

def test_credparser_username_non_ascii_fails():
    with pytest.raises(UsageError):
        CredParser(username="user\u00e9", password="password", seed_path=TEST_SEED_PATH)

def test_credparser_password_non_ascii_fails():
    with pytest.raises(UsageError):
        CredParser(username="user", password="pass\u00e9", seed_path=TEST_SEED_PATH)

def test_credparser_load_invalid_credentials():
    parser = CredParser(seed_path=TEST_SEED_PATH)
    with pytest.raises(DecodeFailure):
        parser.load("invalid-string")

def test_credparser_readonly_attribute_username():
    parser = CredParser(seed_path=TEST_SEED_PATH)
    with pytest.raises(AttributeError):
        parser.username = "username"

def test_credparser_readonly_attribute_password():
    parser = CredParser(seed_path=TEST_SEED_PATH)
    with pytest.raises(AttributeError):
        parser.password = "password"

def test_credparser_readonly_attribute_credentials():
    parser = CredParser(seed_path=TEST_SEED_PATH)
    with pytest.raises(AttributeError):
        parser.credentials = "invalid-string"

def test_credparser_config_salt_len_fails():
    with pytest.raises(ConfigError):
        load_config(config_file=Path(__file__).parent / 'dot_config_test_salt')

def test_credparser_config_min_hash_rounds_fails():
    with pytest.raises(ConfigError):
        load_config(config_file=Path(__file__).parent / 'dot_config_test_min_hash')

def test_credparser_config_min_higher_than_max_hash_rounds_fails():
    with pytest.raises(ConfigError):
        load_config(config_file=Path(__file__).parent / 'dot_config_test_minmax_hash')


def test_credparser_custom_signer_encode_decode():
    # Credentials encoded with a custom signer should decode correctly
    parser = CredParser(
        username="user", password="password",
        signer="custom_signer",
        seed_path=TEST_SEED_PATH
    )
    assert parser.username == "user"
    assert parser.password == "password"
    assert parser.credentials is not None

def test_credparser_custom_signer_stored():
    # The signer value should be accessible on the instance
    parser = CredParser(
        username="user", password="password",
        signer="custom_signer",
        seed_path=TEST_SEED_PATH
    )
    assert parser.signer == "custom_signer"

def test_credparser_custom_signer_wrong_signer_fails():
    # Credentials encoded with one signer cannot be decoded with a different signer
    parser = CredParser(
        username="user", password="password",
        signer="signer_a",
        seed_path=TEST_SEED_PATH
    )
    encoded = parser.credentials
    with pytest.raises(DecodeFailure):
        CredParser(credentials=encoded, signer="signer_b", seed_path=TEST_SEED_PATH)

def test_credparser_custom_signer_default_signer_fails():
    # Credentials encoded with a custom signer cannot be decoded with the default signer
    parser = CredParser(
        username="user", password="password",
        signer="definitely_not_os_user",
        seed_path=TEST_SEED_PATH
    )
    encoded = parser.credentials
    with pytest.raises(DecodeFailure):
        CredParser(credentials=encoded, seed_path=TEST_SEED_PATH)

def test_credparser_load_with_custom_signer():
    # load() should use the signer set on the instance
    parser_enc = CredParser(
        username="user", password="password",
        signer="custom_signer",
        seed_path=TEST_SEED_PATH
    )
    encoded = parser_enc.credentials

    parser_dec = CredParser(signer="custom_signer", seed_path=TEST_SEED_PATH)
    parser_dec.load(encoded)
    assert parser_dec.username == "user"
    assert parser_dec.password == "password"

def test_credparser_reset_with_custom_signer():
    # reset() with a new signer should re-encode under the new signer
    parser = CredParser(
        username="user", password="password",
        signer="signer_a",
        seed_path=TEST_SEED_PATH
    )
    parser.reset(username="newuser", password="newpassword", signer="signer_b")
    assert parser.username == "newuser"
    assert parser.password == "newpassword"
    assert parser.signer == "signer_b"


# =============================================================================
# Concurrent seed initialization (issue #4)
# =============================================================================

@pytest.fixture(params=['link', 'no_link'])
def link_mode(request, monkeypatch) -> str:
    ''' Run a test both with hard links and with the exclusive-create fallback '''
    if request.param == 'no_link':
        monkeypatch.setattr(os, 'link', deny_link)
    return request.param


def test_seed_create(tmp_path, link_mode):
    seed_path = tmp_path / 'seed_dir' / 'master.seed'
    seed = MasterSeed(allow_init=True, seed_path=seed_path).seed
    assert len(seed) == 1024
    assert MasterSeed(allow_init=False, seed_path=seed_path).seed == seed
    # No temp files may be left behind, they contain the seed
    assert os.listdir(seed_path.parent) == ['master.seed']
    if os.name == 'posix':
        assert seed_path.stat().st_mode & 0o777 == 0o600


def test_seed_create_race_keeps_existing_seed(tmp_path, monkeypatch, link_mode):
    # Another process publishes its seed after our existence check has passed
    seed_path = tmp_path / 'master.seed'
    winner = b'w' * 1024
    real_token_bytes = secrets.token_bytes

    def lose_race(size: int) -> bytes:
        seed_path.write_bytes(winner)
        return real_token_bytes(size)

    monkeypatch.setattr(secrets, 'token_bytes', lose_race)
    master_seed = MasterSeed(allow_init=True, seed_path=seed_path)
    assert seed_path.read_bytes() == winner
    assert master_seed.seed == winner
    assert os.listdir(tmp_path) == ['master.seed']


def test_seed_never_visible_while_partial(tmp_path, monkeypatch):
    # The seed path must not exist until the complete seed can be linked to it
    seed_path = tmp_path / 'master.seed'
    real_link = os.link
    observed = []

    def checked_link(src: str, dst: str) -> None:
        observed.append((os.path.exists(dst), os.path.getsize(src)))
        real_link(src, dst)

    monkeypatch.setattr(os, 'link', checked_link)
    MasterSeed(allow_init=True, seed_path=seed_path)
    assert observed == [(False, 1024)]


def test_seed_read_waits_for_pending_write(tmp_path):
    # Without hard links, a new seed file is briefly empty while it is written
    seed_path = tmp_path / 'master.seed'
    seed_path.touch()
    writer = threading.Timer(0.1, seed_path.write_bytes, args=(b's' * 1024,))
    writer.start()
    try:
        master_seed = MasterSeed(allow_init=True, seed_path=seed_path)
        assert master_seed.seed == b's' * 1024
    finally:
        writer.join()


@pytest.mark.parametrize('size', [0, 1, 1023])
def test_seed_too_short_fails(tmp_path, monkeypatch, size):
    monkeypatch.setattr(seed_module, '_SHORT_SEED_WAIT', 0)
    seed_path = tmp_path / 'master.seed'
    seed_path.write_bytes(b's' * size)
    with pytest.raises(InitFailure):
        CredParser(username="user", password="password", seed_path=seed_path)
    with pytest.raises(InitFailure):
        CredParser(credentials="credential-string", seed_path=seed_path)
    # The invalid seed is reported, never replaced
    assert seed_path.read_bytes() == b's' * size


@pytest.mark.parametrize('size', [1024, 1025, 4096])
def test_seed_minimum_length_or_longer(tmp_path, size):
    seed_path = tmp_path / 'master.seed'
    seed_path.write_bytes(b's' * size)
    encoded = CredParser(
        username="user", password="password", seed_path=seed_path
    ).credentials
    parser = CredParser(credentials=encoded, seed_path=seed_path)
    assert parser.password == "password"


@pytest.mark.parametrize('mode', ['link', 'no_link'])
def test_seed_concurrent_processes_agree(tmp_path, mode):
    ctx = multiprocessing.get_context('spawn')
    count = 8
    barrier = ctx.Barrier(count)
    results = ctx.Queue()
    seed_path = tmp_path / 'seed_dir' / 'master.seed'
    workers = [
        ctx.Process(
            target=init_seed_worker, args=(seed_path, mode, barrier, results)
        )
        for _ in range(count)
    ]
    try:
        for worker in workers:
            worker.start()
        seeds = [results.get(timeout=60) for _ in workers]
        for worker in workers:
            worker.join(timeout=10)
    finally:
        # Never leave a stuck worker behind, it would hang the test run
        for worker in workers:
            if worker.is_alive():
                worker.terminate()
    assert set(seeds) == {seed_path.read_bytes()}
    assert len(seeds[0]) == 1024


# Cleanup fixture - runs after all tests complete
@pytest.fixture(scope="module", autouse=True)
def cleanup_test_directory():
    '''Cleanup test directory after all tests complete'''
    yield
    test_dir = TEST_SEED_PATH.parent
    if test_dir.exists():
        shutil.rmtree(test_dir)
