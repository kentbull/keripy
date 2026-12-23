"""A v2 group reply proposed by one installed command and approved by another."""
import shutil
import subprocess

import pytest

from keri import Vrsn_2_0 as V2
from keri.cli.common import setupHby
from tests.cli.commands.test_ipex_v2_issuance_cli import PASSCODE
from tests.cli.commands.test_ipex_v2_issuance_cli import live_parties as live_parties
from tests.cli.commands.test_ipex_v2_negotiation_cli import kli
from tests.cli.commands.vc.test_acdc_v2_registry_cli import group_registry


pytestmark = pytest.mark.real_store_roots


def propose_and_join(tmp_path, proposer, joiner, *command):
    """Run a proposing command while the other member approves it with multisig join."""
    log = tmp_path / f'{command[0]}.log'
    with log.open('w') as output:
        process = subprocess.Popen([shutil.which('kli'), *command, *proposer['args']],
                                   cwd=tmp_path, stdout=output, stderr=subprocess.STDOUT)
        try:
            joined = kli(tmp_path, 'multisig', 'join', '--name', joiner['name'],
                         '--base', joiner['base'], '--passcode', PASSCODE,
                         '--version', '2.0', '--auto')
            process.wait(timeout=25)
            assert process.returncode == 0 and 'ERR:' not in log.read_text(), log.read_text()
        finally:
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=5)
    return joined, log.read_text()


def test_group_end_role_and_location_complete_at_both_members(tmp_path, live_parties):
    (lead, peer), holder, _ = group_registry(tmp_path, live_parties)
    gid, eid, url = lead['pre'], holder['pre'], 'http://127.0.0.1:5642/group'

    joined, proposed = propose_and_join(tmp_path, lead, peer,
                                        'ends', 'add', '--role', 'mailbox', '--eid', eid)
    assert 'Endpoint Role Authorization' in joined
    assert 'End role authorization added for role mailbox' in joined
    assert 'End role authorization added for role mailbox' in proposed

    joined, proposed = propose_and_join(tmp_path, peer, lead, 'location', 'add', '--url', url)
    assert 'Endpoint Location' in joined
    assert f'Location {url} added for aid {gid}' in joined
    assert f'Location {url} added for aid {gid}' in proposed

    for side in (lead, peer):
        hby = setupHby(name=side['name'], base=side['base'], bran=PASSCODE, noPrompt=True, version=V2)
        try:
            assert hby.db.ends.get(keys=(gid, 'mailbox', eid)).allowed
            assert hby.db.locs.get(keys=(gid, 'http')).url == url
            for said in (hby.db.eans.get(keys=(gid, 'mailbox', eid)),
                         hby.db.lans.get(keys=(gid, 'http'))):
                assert hby.db.rpys.get(keys=(said.qb64,)).pvrsn == V2
        finally:
            hby.close()
