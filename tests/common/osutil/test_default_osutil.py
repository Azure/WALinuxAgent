# Copyright 2018 Microsoft Corporation
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# Requires Python 2.4+ and Openssl 1.0+
#

import os

from azurelinuxagent.common import conf
from azurelinuxagent.common.exception import OSUtilError
from azurelinuxagent.common.osutil.default import DefaultOSUtil, shellutil  # pylint: disable=unused-import
from azurelinuxagent.common.utils import fileutil
from tests.lib.tools import AgentTestCase, Mock, patch


class DefaultOsUtilTestCase(AgentTestCase):
    def test_default_service_name(self):
        self.assertEqual(DefaultOSUtil().get_service_name(), "waagent")


class TestSSHKeyPath(AgentTestCase):
    def setUp(self):
        super(TestSSHKeyPath, self).setUp()
        self.home = os.path.join(self.tmp_dir, "alice")
        self.ssh = os.path.join(self.home, ".ssh")
        os.makedirs(self.ssh)
        self.util = DefaultOSUtil()
        self.util.get_userentry = Mock(return_value=Mock(pw_dir=self.home))

    @patch.object(fileutil, "chowner")
    def test_public_key_accepts_ssh_dir_under_aliased_home_base(self, _):
        base = os.path.join(self.tmp_dir, "homes")
        os.symlink(self.tmp_dir, base)
        self.util.get_userentry.return_value.pw_dir = os.path.join(base, "alice")
        self.util.selinux = False
        with patch.object(conf, "get_home_dir", return_value=base):
            self.util.deploy_ssh_pubkey("alice", ("$HOME/alice/.ssh/authorized_keys", None, "ssh-rsa test"))
        self.assertEqual("ssh-rsa test\n", fileutil.read_file(os.path.join(self.ssh, "authorized_keys")))

    @patch.object(fileutil, "mkdir")
    def test_public_key_rejects_paths_resolving_outside_account_ssh_dir(self, mkdir):
        os.symlink(self.tmp_dir, os.path.join(self.ssh, "link"))
        for path in (self.home + "/.profile", self.home + "/../alice2/.ssh/key", self.ssh + "/link/key"):
            with self.assertRaises(OSUtilError):
                self.util.deploy_ssh_pubkey("alice", (path, None, "ssh-rsa test"))
        mkdir.assert_not_called()

    @patch.object(fileutil, "mkdir")
    def test_keypair_checks_the_companion_of_the_supplied_name_before_writing(self, mkdir):
        key = os.path.join(self.ssh, "key")
        os.symlink("private", key)
        os.symlink(os.path.join(self.tmp_dir, "outside"), key + ".pub")
        with self.assertRaises(OSUtilError):
            self.util.deploy_ssh_keypair("alice", (key, "fingerprint"))
        mkdir.assert_not_called()

    @patch("azurelinuxagent.common.osutil.default.CryptUtil.get_pubkey_from_prv", return_value="public")
    @patch.object(fileutil, "chowner")
    def test_keypair_ignores_trailing_separators_when_naming_the_companion(self, *_):
        self.util.selinux = False
        fileutil.write_file(os.path.join(self.tmp_dir, "fingerprint.prv"), "private")
        with patch.object(conf, "get_lib_dir", return_value=self.tmp_dir):
            self.util.deploy_ssh_keypair("alice", (os.path.join(self.ssh, "key") + "//", "fingerprint"))
        self.assertEqual("private", fileutil.read_file(os.path.join(self.ssh, "key")))
        self.assertEqual("public", fileutil.read_file(os.path.join(self.ssh, "key.pub")))
