# Copyright 2019 Microsoft Corporation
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
# Requires Python 2.6+ and Openssl 1.0+
#
import unittest

from azurelinuxagent.common.osutil.openbsd import OpenBSDOSUtil
from tests.lib.tools import AgentTestCase, call, patch
from .test_default import osutil_get_dhcp_pid_should_return_a_list_of_pids


class TestAlpineOSUtil(AgentTestCase):
    def setUp(self):
        AgentTestCase.setUp(self)

    def tearDown(self):
        AgentTestCase.tearDown(self)

    def test_get_dhcp_pid_should_return_a_list_of_pids(self):
        osutil_get_dhcp_pid_should_return_a_list_of_pids(self, OpenBSDOSUtil())

    def test_del_account_should_not_modify_system_users(self):
        osutil = OpenBSDOSUtil()
        with patch.object(osutil, 'is_sys_user', return_value=True) as is_sys_user:
            with patch.object(osutil, '_run_command_without_raising') as run_command:
                with patch.object(osutil, 'conf_sudoer') as conf_sudoer:
                    osutil.del_account('system-user')

        is_sys_user.assert_called_once_with('system-user')
        run_command.assert_not_called()
        conf_sudoer.assert_not_called()

    def test_del_account_should_delete_non_system_users(self):
        osutil = OpenBSDOSUtil()
        with patch.object(osutil, 'is_sys_user', return_value=False) as is_sys_user:
            with patch.object(osutil, '_run_command_without_raising') as run_command:
                with patch.object(osutil, 'conf_sudoer') as conf_sudoer:
                    osutil.del_account('regular-user')

        is_sys_user.assert_called_once_with('regular-user')
        self.assertEqual(run_command.call_args_list, [
            call(['touch', '/var/run/utmp']),
            call(['userdel', '-r', 'regular-user'])
        ])
        conf_sudoer.assert_called_once_with('regular-user', remove=True)


if __name__ == '__main__':
    unittest.main()
