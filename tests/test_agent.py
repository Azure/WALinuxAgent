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
# Requires Python 2.6+ and Openssl 1.0+
#

import os.path

import azurelinuxagent.common.logger as logger

from azurelinuxagent.agent import parse_args, Agent, usage, AgentCommands, main
from azurelinuxagent.common import conf
from azurelinuxagent.common.exception import CGroupsException
from azurelinuxagent.ga import logcollector, cgroupconfigurator
from azurelinuxagent.common.utils import fileutil
from azurelinuxagent.common.utils.shellutil import CommandError
from azurelinuxagent.ga.cgroupapi import InvalidCgroupMountpointException, CgroupV1, CgroupV2
from azurelinuxagent.ga.collect_logs import CollectLogsHandler
from azurelinuxagent.ga.cgroupcontroller import AGENT_LOG_COLLECTOR
from azurelinuxagent.ga.firewall_manager import IpTables, NfTables
from tests.lib.mock_cgroup_environment import mock_cgroup_v1_environment, mock_cgroup_v2_environment
from tests.lib.tools import AgentTestCase, data_dir, Mock, patch

EXPECTED_CONFIGURATION = \
"""AutoUpdate.Enabled = True
AutoUpdate.GAFamily = Prod
AutoUpdate.UpdateToLatestVersion = True
Autoupdate.Frequency = 3600
DVD.MountPoint = /mnt/cdrom/secure
Debug.AgentAnonMemoryQuota = 314572800
Debug.AgentCpuQuota = 50
Debug.AgentCpuThrottledTimeThreshold = 120
Debug.AgentMemoryConsecutiveBreachCount = 3
Debug.AgentMemoryMaxRestartsPerVersion = 5
Debug.AgentMemoryMinRestartIntervalSeconds = 259200
Debug.AutoUpdateHotfixFrequency = 14400
Debug.AutoUpdateNormalFrequency = 86400
Debug.CgroupCheckPeriod = 300
Debug.CgroupDisableOnProcessCheckFailure = True
Debug.CgroupDisableOnQuotaCheckFailure = True
Debug.CgroupLogMetrics = False
Debug.EnableAgentMemoryUsageCheck = True
Debug.EnableAgentSignatureValidation = False
Debug.EnableCgroupV2ResourceLimiting = False
Debug.EnableExtSignatureValidation = True
Debug.EnableExtensionPolicy = True
Debug.EnableFastTrack = True
Debug.EnableGAVersioning = True
Debug.EtpCollectionPeriod = 300
Debug.FirewallRulesLogPeriod = 86400
Debug.IgnoreExtSignatureValidationErrors = True
Debug.LogCollectorInitialDelay = 300
Debug.SignatureValidationInitialDelay = 600
Debug.SignatureValidationTelemetryExpiryTime = 2027-06-01
Debug.SignatureValidationTimeout = 10
DetectScvmmEnv = False
EnableOverProvisioning = True
Extension.LogDir = /var/log/azure
Extensions.Enabled = True
Extensions.GoalStatePeriod = 6
Extensions.InitialGoalStatePeriod = 6
Extensions.WaitForCloudInit = False
Extensions.WaitForCloudInitTimeout = 3600
HttpProxy.Host = None
HttpProxy.Port = None
Lib.Dir = /var/lib/waagent
Logs.Collect = True
Logs.CollectPeriod = 3600
Logs.Console = True
Logs.Verbose = False
OS.AllowHTTP = False
OS.CheckRdmaDriver = False
OS.EnableFIPS = True
OS.EnableFirewall = False
OS.EnableFirewallPeriod = 300
OS.EnableRDMA = False
OS.HomeDir = /home
OS.MonitorDhcpClientRestartPeriod = 30
OS.OpensslPath = /usr/bin/openssl
OS.PasswordPath = /etc/shadow
OS.RemovePersistentNetRulesPeriod = 30
OS.RootDeviceScsiTimeout = 300
OS.RootDeviceScsiTimeoutPeriod = 30
OS.SshClientAliveInterval = 42
OS.SshDir = /notareal/path
OS.SudoersDir = /etc/sudoers.d
OS.UpdateRdmaDriver = False
Pid.File = /var/run/waagent.pid
Policy.PolicyFilePath = /etc/waagent_policy.json
Protocol.EndpointDiscovery = dhcp
Provisioning.Agent = auto
Provisioning.AllowResetSysUser = False
Provisioning.DecodeCustomData = False
Provisioning.DeleteRootPassword = True
Provisioning.ExecuteCustomData = False
Provisioning.MonitorHostName = True
Provisioning.MonitorHostNamePeriod = 30
Provisioning.PasswordCryptId = 6
Provisioning.PasswordCryptSaltLength = 10
Provisioning.RegenerateSshHostKeyPair = True
Provisioning.SshHostKeyPairType = rsa
ResourceDisk.EnableSwap = False
ResourceDisk.EnableSwapEncryption = False
ResourceDisk.Filesystem = ext4
ResourceDisk.Format = True
ResourceDisk.MountOptions = None
ResourceDisk.MountPoint = /mnt/resource
ResourceDisk.SwapSizeMB = 0""".split('\n')


class TestAgent(AgentTestCase):
    def tearDown(self):
        # These tests instantiate the Agent class, which has the side effect
        # of initializing the global logger and conf objects; reset them.
        logger.DEFAULT_LOGGER = logger.Logger()
        conf.__conf__.values = {}

    def test_accepts_configuration_path(self):
        conf_path = os.path.join(data_dir, "test_waagent.conf")
        c, f, v, d, cfp, lcm, _ = parse_args(["-configuration-path:" + conf_path])  # pylint: disable=unused-variable
        self.assertEqual(cfp, conf_path)

    @patch("os.path.exists", return_value=True)
    def test_checks_configuration_path(self, mock_exists):
        conf_path = "/foo/bar-baz/something.conf"
        c, f, v, d, cfp, lcm, _ = parse_args(["-configuration-path:"+conf_path])  # pylint: disable=unused-variable
        self.assertEqual(cfp, conf_path)
        self.assertEqual(mock_exists.call_count, 1)

    @patch("sys.stderr")
    @patch("os.path.exists", return_value=False)
    @patch("sys.exit", side_effect=Exception)
    def test_rejects_missing_configuration_path(self, mock_exit, mock_exists, mock_stderr):  # pylint: disable=unused-argument
        try:
            c, f, v, d, cfp, lcm, _ = parse_args(["-configuration-path:/foo/bar.conf"])  # pylint: disable=unused-variable
        except Exception:
            self.assertEqual(mock_exit.call_count, 1)

    def test_configuration_path_defaults_to_none(self):
        c, f, v, d, cfp, lcm, _ = parse_args([])  # pylint: disable=unused-variable
        self.assertEqual(cfp, None)

    def test_agent_accepts_configuration_path(self):
        Agent(False, conf_file_path=os.path.join(data_dir, "test_waagent.conf"))
        self.assertTrue(conf.get_fips_enabled())

    @patch("azurelinuxagent.common.conf.load_conf_from_file")
    def test_agent_uses_default_configuration_path(self, mock_load):
        Agent(False)
        mock_load.assert_called_once_with("/etc/waagent.conf")

    @patch("azurelinuxagent.daemon.get_daemon_handler")
    @patch("azurelinuxagent.common.conf.load_conf_from_file")
    def test_agent_does_not_pass_configuration_path(self,
                mock_load, mock_handler):

        mock_daemon = Mock()
        mock_daemon.run = Mock()
        mock_handler.return_value = mock_daemon

        agent = Agent(False)
        agent.daemon()

        mock_daemon.run.assert_called_once_with(child_args=None)
        self.assertEqual(1, mock_load.call_count)

    @patch("azurelinuxagent.daemon.get_daemon_handler")
    @patch("azurelinuxagent.common.conf.load_conf_from_file")
    def test_agent_passes_configuration_path(self, mock_load, mock_handler):

        mock_daemon = Mock()
        mock_daemon.run = Mock()
        mock_handler.return_value = mock_daemon

        agent = Agent(False, conf_file_path="/foo/bar.conf")
        agent.daemon()

        mock_daemon.run.assert_called_once_with(child_args="-configuration-path:/foo/bar.conf")
        self.assertEqual(1, mock_load.call_count)

    @patch("azurelinuxagent.common.conf.get_ext_log_dir")
    def test_agent_ensures_extension_log_directory(self, mock_dir):
        ext_log_dir = os.path.join(self.tmp_dir, "FauxLogDir")
        mock_dir.return_value = ext_log_dir

        self.assertFalse(os.path.isdir(ext_log_dir))
        agent = Agent(False,  # pylint: disable=unused-variable
                    conf_file_path=os.path.join(data_dir, "test_waagent.conf"))
        self.assertTrue(os.path.isdir(ext_log_dir))

    @patch("azurelinuxagent.common.logger.error")
    @patch("azurelinuxagent.common.conf.get_ext_log_dir")
    def test_agent_logs_if_extension_log_directory_is_a_file(self, mock_dir, mock_log):
        ext_log_dir = os.path.join(self.tmp_dir, "FauxLogDir")
        mock_dir.return_value = ext_log_dir
        fileutil.write_file(ext_log_dir, "Foo")

        self.assertTrue(os.path.isfile(ext_log_dir))
        self.assertFalse(os.path.isdir(ext_log_dir))
        agent = Agent(False,  # pylint: disable=unused-variable
                      conf_file_path=os.path.join(data_dir, "test_waagent.conf"))
        self.assertTrue(os.path.isfile(ext_log_dir))
        self.assertFalse(os.path.isdir(ext_log_dir))
        self.assertEqual(1, mock_log.call_count)

    def test_agent_get_configuration(self):
        Agent(False, conf_file_path=os.path.join(data_dir, "test_waagent.conf"))

        actual_configuration = []
        configuration = conf.get_configuration()
        for k in sorted(configuration.keys()):
            actual_configuration.append("{0} = {1}".format(k, configuration[k]))
        self.assertListEqual(EXPECTED_CONFIGURATION, actual_configuration)

    def test_checks_log_collector_mode(self):
        # Specify full mode
        c, f, v, d, cfp, lcm, _ = parse_args(["-collect-logs", "-full"])  # pylint: disable=unused-variable
        self.assertEqual(c, "collect-logs")
        self.assertEqual(lcm, True)

        # Defaults to None if mode not specified
        c, f, v, d, cfp, lcm, _ = parse_args(["-collect-logs"])  # pylint: disable=unused-variable
        self.assertEqual(c, "collect-logs")
        self.assertEqual(lcm, False)

    @patch("sys.stderr")
    @patch("sys.exit", side_effect=Exception)
    def test_rejects_invalid_log_collector_mode(self, mock_exit, mock_stderr):  # pylint: disable=unused-argument
        try:
            c, f, v, d, cfp, lcm, _ = parse_args(["-collect-logs", "-notvalid"])  # pylint: disable=unused-variable
        except Exception:
            self.assertEqual(mock_exit.call_count, 1)

    @patch("os.path.exists", return_value=True)
    @patch("azurelinuxagent.agent.LogCollector")
    def test_calls_collect_logs_with_proper_mode(self, mock_log_collector, *args):  # pylint: disable=unused-argument
        agent = Agent(False, conf_file_path=os.path.join(data_dir, "test_waagent.conf"))
        mock_log_collector.return_value.collect_logs_and_get_archive.return_value = (Mock(), Mock())    # LogCollector.collect_logs_and_get_archive returns a tuple

        agent.collect_logs(is_full_mode=True)
        full_mode = mock_log_collector.call_args_list[0][0][0]
        self.assertTrue(full_mode)

        agent.collect_logs(is_full_mode=False)
        full_mode = mock_log_collector.call_args_list[1][0][0]
        self.assertFalse(full_mode)

    @patch("azurelinuxagent.agent.LogCollector")
    def test_calls_collect_logs_on_valid_cgroups_v1(self, mock_log_collector):
        try:
            CollectLogsHandler.enable_monitor_cgroups_check()
            mock_log_collector.return_value.collect_logs_and_get_archive.return_value = (Mock(), Mock())    # LogCollector.collect_logs_and_get_archive returns a tuple

            # Mock cgroup so process is in the log collector slice
            def mock_cgroup(*args, **kwargs):   # pylint: disable=W0613
                relative_path = "{0}/{1}".format(cgroupconfigurator.LOGCOLLECTOR_SLICE, logcollector.CGROUPS_UNIT)
                return CgroupV1(
                    cgroup_name=AGENT_LOG_COLLECTOR,
                    controller_mountpoints={
                        'cpu,cpuacct':"/sys/fs/cgroup/cpu,cpuacct",
                        'memory':"/sys/fs/cgroup/memory"
                    },
                    controller_paths={
                        'cpu,cpuacct':"/sys/fs/cgroup/cpu,cpuacct/{0}".format(relative_path),
                        'memory':"/sys/fs/cgroup/memory/{0}".format(relative_path)
                    }
                )

            with mock_cgroup_v1_environment(self.tmp_dir):
                with patch("azurelinuxagent.ga.cgroupapi.SystemdCgroupApiv1.get_process_cgroup",
                           side_effect=mock_cgroup):
                    agent = Agent(False, conf_file_path=os.path.join(data_dir, "test_waagent.conf"))
                    agent.collect_logs(is_full_mode=True)

                    self.assertEqual(1, mock_log_collector.call_count, "LogCollector should be called once")

        finally:
            CollectLogsHandler.disable_monitor_cgroups_check()

    @patch("azurelinuxagent.agent.LogCollector")
    def test_calls_collect_logs_on_valid_cgroups_v2(self, mock_log_collector):
        try:
            CollectLogsHandler.enable_monitor_cgroups_check()
            mock_log_collector.return_value.collect_logs_and_get_archive.return_value = (
            Mock(), Mock())  # LogCollector.collect_logs_and_get_archive returns a tuple

            # Mock cgroup so process is in the log collector slice
            def mock_cgroup(*args, **kwargs):  # pylint: disable=W0613
                relative_path = "{0}/{1}".format(cgroupconfigurator.LOGCOLLECTOR_SLICE, logcollector.CGROUPS_UNIT)
                return CgroupV2(
                    cgroup_name=AGENT_LOG_COLLECTOR,
                    root_cgroup_path="/sys/fs/cgroup",
                    cgroup_path="/sys/fs/cgroup/{0}".format(relative_path),
                    enabled_controllers=["cpu", "memory"]
                )

            with mock_cgroup_v2_environment(self.tmp_dir):
                with patch("azurelinuxagent.ga.cgroupapi.SystemdCgroupApiv2.get_process_cgroup", side_effect=mock_cgroup):
                    agent = Agent(False, conf_file_path=os.path.join(data_dir, "test_waagent.conf"))
                    agent.collect_logs(is_full_mode=True)

                    self.assertEqual(1, mock_log_collector.call_count, "LogCollector should be called once")

        finally:
            CollectLogsHandler.disable_monitor_cgroups_check()

    @patch("azurelinuxagent.agent.LogCollector")
    def test_doesnt_call_collect_logs_when_cgroup_api_cannot_be_determined(self, mock_log_collector):
        try:
            CollectLogsHandler.enable_monitor_cgroups_check()
            mock_log_collector.run = Mock()

            # Mock cgroup api to raise CGroupsException
            def mock_create_cgroup_api():
                raise CGroupsException("")

            def raise_on_sys_exit(*args):
                raise RuntimeError(args[0] if args else "Exiting")

            with patch("azurelinuxagent.agent.create_cgroup_api", side_effect=mock_create_cgroup_api):
                agent = Agent(False, conf_file_path=os.path.join(data_dir, "test_waagent.conf"))

                with patch("sys.exit", side_effect=raise_on_sys_exit) as mock_exit:
                    try:
                        agent.collect_logs(is_full_mode=True)
                    except RuntimeError as re:
                        self.assertEqual(logcollector.INVALID_CGROUPS_ERRCODE, re.args[0])
                    mock_exit.assert_called_once_with(logcollector.INVALID_CGROUPS_ERRCODE)
        finally:
            CollectLogsHandler.disable_monitor_cgroups_check()

    @patch("azurelinuxagent.agent.LogCollector")
    def test_doesnt_call_collect_logs_if_process_in_wrong_cgroups_v1(self, mock_log_collector):
        try:
            CollectLogsHandler.enable_monitor_cgroups_check()
            mock_log_collector.run = Mock()

            # Mock cgroup so process is in incorrect slice
            def mock_cgroup(*args, **kwargs):   # pylint: disable=W0613
                relative_path = "NOT_THE_CORRECT_PATH"
                return CgroupV1(
                    cgroup_name=AGENT_LOG_COLLECTOR,
                    controller_mountpoints={
                        'cpu,cpuacct': "/sys/fs/cgroup/cpu,cpuacct",
                        'memory': "/sys/fs/cgroup/memory"
                    },
                    controller_paths={
                        'cpu,cpuacct': "/sys/fs/cgroup/cpu,cpuacct/{0}".format(relative_path),
                        'memory': "/sys/fs/cgroup/memory/{0}".format(relative_path)
                    }
                )

            def raise_on_sys_exit(*args):
                raise RuntimeError(args[0] if args else "Exiting")

            with mock_cgroup_v1_environment(self.tmp_dir):
                with patch("azurelinuxagent.ga.cgroupapi.SystemdCgroupApiv1.get_process_cgroup", side_effect=mock_cgroup):
                    agent = Agent(False, conf_file_path=os.path.join(data_dir, "test_waagent.conf"))

                    with patch("sys.exit", side_effect=raise_on_sys_exit) as mock_exit:
                        try:
                            agent.collect_logs(is_full_mode=True)
                        except RuntimeError as re:
                            self.assertEqual(logcollector.UNEXPECTED_CGROUP_PATH_ERRCODE, re.args[0])
                        mock_exit.assert_called_once_with(logcollector.UNEXPECTED_CGROUP_PATH_ERRCODE)
        finally:
            CollectLogsHandler.disable_monitor_cgroups_check()

    @patch("azurelinuxagent.agent.LogCollector")
    def test_doesnt_call_collect_logs_if_process_in_wrong_cgroups_v2(self, mock_log_collector):
        try:
            CollectLogsHandler.enable_monitor_cgroups_check()
            mock_log_collector.run = Mock()

            # Mock cgroup so process is in incorrect slice
            def mock_cgroup(*args, **kwargs):  # pylint: disable=W0613
                relative_path = "NOT_THE_CORRECT_PATH"
                return CgroupV2(
                    cgroup_name=AGENT_LOG_COLLECTOR,
                    root_cgroup_path="/sys/fs/cgroup",
                    cgroup_path="/sys/fs/cgroup/{0}".format(relative_path),
                    enabled_controllers=["cpu", "memory"]
                )

            def raise_on_sys_exit(*args):
                raise RuntimeError(args[0] if args else "Exiting")

            with mock_cgroup_v2_environment(self.tmp_dir):
                with patch("azurelinuxagent.ga.cgroupapi.SystemdCgroupApiv2.get_process_cgroup",
                           side_effect=mock_cgroup):
                    agent = Agent(False, conf_file_path=os.path.join(data_dir, "test_waagent.conf"))

                    with patch("sys.exit", side_effect=raise_on_sys_exit) as mock_exit:
                        try:
                            agent.collect_logs(is_full_mode=True)
                        except RuntimeError as re:
                            self.assertEqual(logcollector.UNEXPECTED_CGROUP_PATH_ERRCODE, re.args[0])
                        mock_exit.assert_called_once_with(logcollector.UNEXPECTED_CGROUP_PATH_ERRCODE)
        finally:
            CollectLogsHandler.disable_monitor_cgroups_check()

    @patch('azurelinuxagent.agent.create_cgroup_api', side_effect=InvalidCgroupMountpointException("Test"))
    @patch("azurelinuxagent.agent.LogCollector")
    def test_doesnt_call_collect_logs_on_non_systemd_cgroups_v1_mountpoints(self, mock_log_collector, _):
        try:
            CollectLogsHandler.enable_monitor_cgroups_check()
            mock_log_collector.run = Mock()

            def raise_on_sys_exit(*args):
                raise RuntimeError(args[0] if args else "Exiting")

            with mock_cgroup_v1_environment(self.tmp_dir):
                agent = Agent(False, conf_file_path=os.path.join(data_dir, "test_waagent.conf"))

                with patch("sys.exit", side_effect=raise_on_sys_exit) as mock_exit:
                    try:
                        agent.collect_logs(is_full_mode=True)
                    except RuntimeError as re:
                        self.assertEqual(logcollector.INVALID_CGROUPS_ERRCODE, re.args[0])
                    mock_exit.assert_called_once_with(logcollector.INVALID_CGROUPS_ERRCODE)
        finally:
            CollectLogsHandler.disable_monitor_cgroups_check()

    @patch("azurelinuxagent.agent.LogCollector")
    def test_doesnt_call_collect_logs_if_either_controller_not_mounted(self, mock_log_collector):
        try:
            CollectLogsHandler.enable_monitor_cgroups_check()
            mock_log_collector.run = Mock()

            # Mock cgroup so process is in the log collector slice and cpu is not mounted
            def mock_cgroup(*args, **kwargs):   # pylint: disable=W0613
                relative_path = "{0}/{1}".format(cgroupconfigurator.LOGCOLLECTOR_SLICE, logcollector.CGROUPS_UNIT)
                return CgroupV1(
                    cgroup_name=AGENT_LOG_COLLECTOR,
                    controller_mountpoints={
                        'memory': "/sys/fs/cgroup/memory"
                    },
                    controller_paths={
                        'memory': "/sys/fs/cgroup/memory/{0}".format(relative_path)
                    }
                )

            def raise_on_sys_exit(*args):
                raise RuntimeError(args[0] if args else "Exiting")

            with mock_cgroup_v1_environment(self.tmp_dir):
                with patch("azurelinuxagent.ga.cgroupapi.SystemdCgroupApiv1.get_process_cgroup",
                           side_effect=mock_cgroup):
                    agent = Agent(False, conf_file_path=os.path.join(data_dir, "test_waagent.conf"))

                    with patch("sys.exit", side_effect=raise_on_sys_exit) as mock_exit:
                        try:
                            agent.collect_logs(is_full_mode=True)
                        except RuntimeError as re:
                            self.assertEqual(logcollector.INVALID_CGROUPS_ERRCODE, re.args[0])
                        mock_exit.assert_called_once_with(logcollector.INVALID_CGROUPS_ERRCODE)
        finally:
            CollectLogsHandler.disable_monitor_cgroups_check()

    @patch("azurelinuxagent.agent.LogCollector")
    @patch("azurelinuxagent.ga.collect_logs.LogCollectorMonitorHandler.get_max_recorded_metrics")
    def test_collect_log_should_output_resource_usage_summary(self, mock_get_max_recorded_metrics, mock_log_collector):
        try:
            CollectLogsHandler.enable_monitor_cgroups_check()
            mock_log_collector.return_value.collect_logs_and_get_archive.return_value = (Mock(), Mock())  # LogCollector.collect_logs_and_get_archive returns a tuple
            mock_get_max_recorded_metrics.return_value = {}

            # Mock cgroup so process is in the log collector slice
            def mock_cgroup(*args, **kwargs):  # pylint: disable=W0613
                relative_path = "{0}/{1}".format(cgroupconfigurator.LOGCOLLECTOR_SLICE, logcollector.CGROUPS_UNIT)
                return CgroupV1(
                    cgroup_name=AGENT_LOG_COLLECTOR,
                    controller_mountpoints={
                        'cpu,cpuacct': "/sys/fs/cgroup/cpu,cpuacct",
                        'memory': "/sys/fs/cgroup/memory"
                    },
                    controller_paths={
                        'cpu,cpuacct': "/sys/fs/cgroup/cpu,cpuacct/{0}".format(relative_path),
                        'memory': "/sys/fs/cgroup/memory/{0}".format(relative_path)
                    }
                )

            with mock_cgroup_v1_environment(self.tmp_dir):
                with patch("azurelinuxagent.ga.cgroupapi.SystemdCgroupApiv1.get_process_cgroup", side_effect=mock_cgroup):
                    agent = Agent(False, conf_file_path=os.path.join(data_dir, "test_waagent.conf"))
                    agent.collect_logs(is_full_mode=True)

                    self.assertEqual(1, mock_log_collector.call_count, "LogCollector should be called once")
                    self.assertEqual(1, mock_get_max_recorded_metrics.call_count, "get_max_recorded_metrics should be called once")

        finally:
            CollectLogsHandler.disable_monitor_cgroups_check()

    def test_it_should_parse_setup_firewall_properly(self):
        cmd, _, _, _, _, _, wire_server_address = parse_args(["-{0}={1}".format(AgentCommands.SetupFirewall, "1.2.3.4")])

        self.assertEqual(cmd, AgentCommands.SetupFirewall)
        self.assertEqual(wire_server_address, "1.2.3.4")

        # Defaults to None if command is different
        cmd, _, _, _, _, _, wire_server_address = parse_args(["-{0}".format(AgentCommands.Help)])
        self.assertEqual(cmd, AgentCommands.Help)
        self.assertEqual(None, wire_server_address)

    def test_setup_firewall_should_return_early_when_firewalld_is_enabled(self):
        firewall_manager = Mock(spec=IpTables)

        with patch("azurelinuxagent.agent.FirewallManager.create", return_value=firewall_manager):
            with patch("azurelinuxagent.agent.run_command", return_value="enabled"):
                with patch("azurelinuxagent.agent.threading.current_thread"):
                    with self.assertRaises(SystemExit) as context:
                        Agent.setup_firewall("168.63.129.16")

        self.assertEqual(0, context.exception.code)
        firewall_manager.setup.assert_not_called()

    def test_setup_firewall_should_not_return_early_when_firewalld_is_not_enabled(self):
        firewall_manager = Mock(spec=IpTables)
        firewalld_not_enabled = CommandError(
            command=["systemctl", "is-enabled", "--type=service", "firewalld.service"],
            return_code=1,
            stdout="disabled",
            stderr="")

        with patch("azurelinuxagent.agent.FirewallManager.create", return_value=firewall_manager):
            with patch("azurelinuxagent.agent.run_command", side_effect=firewalld_not_enabled):
                with patch("azurelinuxagent.agent.threading.current_thread"):
                    Agent.setup_firewall("168.63.129.16")

        firewall_manager.setup.assert_called_once_with()

    def test_setup_firewall_should_never_return_early_if_nftables_is_firewall_manager(self):
        firewall_manager = Mock(spec=NfTables)

        with patch("azurelinuxagent.agent.FirewallManager.create", return_value=firewall_manager):
            with patch("azurelinuxagent.agent.run_command") as run_command:
                with patch("azurelinuxagent.agent.threading.current_thread"):
                    Agent.setup_firewall("168.63.129.16")

        run_command.assert_not_called()
        firewall_manager.setup.assert_called_once_with()

    def test_it_should_ignore_empty_arguments(self):

        cmd, _, _, _, _, _, wire_server_address = parse_args(["-{0}={1}".format(AgentCommands.SetupFirewall, "1.2.3.4"), ""])

        self.assertEqual(cmd, AgentCommands.SetupFirewall)
        self.assertEqual(wire_server_address, "1.2.3.4")

    def test_agent_usage_message(self):
        message = usage()

        # Python 2.6 does not have assertIn()
        self.assertTrue("-verbose" in message)
        self.assertTrue("-force" in message)
        self.assertTrue("-help" in message)
        self.assertTrue("-configuration-path" in message)
        self.assertTrue("-deprovision" in message)
        self.assertTrue("-register-service" in message)
        self.assertTrue("-version" in message)
        self.assertTrue("-daemon" in message)
        self.assertTrue("-start" in message)
        self.assertTrue("-run-exthandlers" in message)
        self.assertTrue("-show-configuration" in message)
        self.assertTrue("-collect-logs" in message)

        # sanity check
        self.assertFalse("-not-a-valid-option" in message)

    def test_deprovision_exits_with_error_when_an_action_fails(self):
        conf_path = os.path.join(data_dir, "test_waagent.conf")
        for option in ["-deprovision", "-deprovision+user"]:
            with patch("azurelinuxagent.agent.Agent") as mock_agent:
                mock_agent.return_value.deprovision.side_effect = OSError("Directory not empty")
                # assertRaises does not hand back the exception under Python 2.6, so catch it directly
                try:
                    main(["-force", option, "-configuration-path:" + conf_path])
                    self.fail("{0} should exit with an error code".format(option))
                except SystemExit as e:
                    self.assertEqual(1, e.code, "{0} should exit with code 1".format(option))
