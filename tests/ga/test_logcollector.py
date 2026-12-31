# Microsoft Azure Linux Agent
#
# Copyright 2020 Microsoft Corporation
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

import os
import shutil
import stat
import tempfile
import zipfile

from azurelinuxagent.common import conf
from azurelinuxagent.ga import logcollector
from azurelinuxagent.ga.logcollector import LogCollector
from azurelinuxagent.common.utils import fileutil
from azurelinuxagent.common.utils.fileutil import rm_dirs, mkdir, rm_files
from tests.lib.tools import AgentTestCase, is_python_version_26, patch, skip_if_predicate_true, data_dir

SMALL_FILE_SIZE = 1 * 1024 * 1024  # 1 MB
LARGE_FILE_SIZE = 5 * 1024 * 1024  # 5 MB


@skip_if_predicate_true(is_python_version_26, "Disabled on Python 2.6")
class TestLogCollectorPathsAndPermissions(AgentTestCase):

    def test_it_should_create_private_directories_with_a_permissive_umask(self):
        collector_dir = os.path.join(self.tmp_dir, "logcollector")
        truncated_dir = os.path.join(collector_dir, "truncated")
        previous_umask = os.umask(0)
        try:
            with patch("azurelinuxagent.ga.logcollector.get_lib_dir", return_value=self.tmp_dir):
                LogCollector._create_base_dirs()
            self.assertEqual(0o700, stat.S_IMODE(os.stat(collector_dir).st_mode))
            self.assertEqual(0o700, stat.S_IMODE(os.stat(truncated_dir).st_mode))
        finally:
            os.umask(previous_umask)

    def test_it_should_preserve_existing_directory_permissions(self):
        collector_dir = os.path.join(self.tmp_dir, "logcollector")
        truncated_dir = os.path.join(collector_dir, "truncated")
        os.makedirs(truncated_dir)
        os.chmod(collector_dir, 0o777)
        os.chmod(truncated_dir, 0o777)

        def check_permissions():
            self.assertEqual(0o777, stat.S_IMODE(os.stat(collector_dir).st_mode))
            self.assertEqual(0o777, stat.S_IMODE(os.stat(truncated_dir).st_mode))

        with patch("azurelinuxagent.ga.logcollector.get_lib_dir", return_value=self.tmp_dir):
            with patch.object(LogCollector, "_set_logger", side_effect=check_permissions) as set_logger:
                LogCollector()
                set_logger.assert_called_once_with()

    def test_it_should_propagate_errors_when_creating_a_directory(self):
        with patch("azurelinuxagent.ga.logcollector.get_lib_dir", return_value=self.tmp_dir):
            with patch("azurelinuxagent.ga.logcollector.os.makedirs", side_effect=OSError("Permission denied")):
                with patch.object(LogCollector, "_set_logger") as set_logger:
                    with self.assertRaises(OSError):
                        LogCollector()
                    self.assertEqual(0, set_logger.call_count)

    def test_it_should_use_configuration_loaded_after_import(self):
        agent_lib_dir = os.path.join(self.tmp_dir, "custom-lib")
        extension_log_dir = os.path.join(self.tmp_dir, "custom-logs")
        agent_log = os.path.join(self.tmp_dir, "waagent.log")
        conf_path = os.path.join(self.tmp_dir, "waagent.conf")
        extension_log = os.path.join(extension_log_dir, "extension", "extension.log")
        os.makedirs(os.path.dirname(extension_log))
        for path in [agent_log, extension_log]:
            with open(path, "w") as output:
                output.write("test log\n")
        with open(conf_path, "w") as config:
            config.write("Lib.Dir={0}\nExtension.LogDir={1}\n".format(agent_lib_dir, extension_log_dir))

        manifest = "copy,$AGENT_LOG\ncopy,$LOG_DIR/*/*\necho,$LIB_DIR\n"
        with patch.dict(conf.__conf__.values, {}, clear=True):
            conf.load_conf_from_file(conf_path)
            with patch("azurelinuxagent.ga.logcollector.get_agent_log_file", return_value=agent_log):
                with patch("azurelinuxagent.ga.logcollector.MANIFEST_NORMAL", manifest):
                    collector = LogCollector()
                    self.assertEqual([agent_log, extension_log], collector._must_collect_files)
                    archive_path, size = collector.collect_logs_and_get_archive()

            collector_dir = os.path.join(agent_lib_dir, "logcollector")
            self.assertEqual(os.path.join(collector_dir, "logs.zip"), archive_path)
            self.assertEqual(archive_path, logcollector.get_compressed_archive_path())
            self.assertEqual(os.path.join(collector_dir, "truncated"), logcollector.get_truncated_files_dir())
            self.assertEqual(0o700, stat.S_IMODE(os.stat(collector_dir).st_mode))
            self.assertEqual(os.path.getsize(agent_log) + os.path.getsize(extension_log), size)
            with zipfile.ZipFile(archive_path) as archive:
                self.assertIn(agent_log.lstrip(os.path.sep), archive.namelist())
                self.assertIn(extension_log.lstrip(os.path.sep), archive.namelist())
                self.assertIn("results.txt", archive.namelist())
            with open(logcollector.get_output_results_file_path()) as results:
                self.assertIn(agent_lib_dir, results.read())


@skip_if_predicate_true(is_python_version_26, "Disabled on Python 2.6")
class TestLogCollector(AgentTestCase):

    @classmethod
    def setUpClass(cls):
        AgentTestCase.setUpClass()

        prefix = "{0}_".format(cls.__class__.__name__)
        cls.tmp_dir = tempfile.mkdtemp(prefix=prefix)
        cls.root_collect_dir = os.path.join(cls.tmp_dir, "files_to_collect")
        mkdir(cls.root_collect_dir)

        cls._mock_constants()
        cls._mock_cgroup()

    @classmethod
    def _mock_constants(cls):
        cls.mock_manifest = patch("azurelinuxagent.ga.logcollector.MANIFEST_NORMAL", cls._build_manifest())
        cls.mock_manifest.start()

        cls.log_collector_dir = os.path.join(cls.tmp_dir, "logcollector")
        cls.mock_log_collector_dir = patch("azurelinuxagent.ga.logcollector.get_log_collector_dir",
                                           return_value=cls.log_collector_dir)
        cls.mock_log_collector_dir.start()

        cls.truncated_files_dir = os.path.join(cls.tmp_dir, "truncated")
        cls.mock_truncated_files_dir = patch("azurelinuxagent.ga.logcollector.get_truncated_files_dir",
                                             return_value=cls.truncated_files_dir)
        cls.mock_truncated_files_dir.start()

        cls.output_results_file_path = os.path.join(cls.log_collector_dir, "results.txt")
        cls.mock_output_results_file_path = patch("azurelinuxagent.ga.logcollector.get_output_results_file_path",
                                                  return_value=cls.output_results_file_path)
        cls.mock_output_results_file_path.start()

        cls.compressed_archive_path = os.path.join(cls.log_collector_dir, "logs.zip")
        cls.mock_compressed_archive_path = patch("azurelinuxagent.ga.logcollector.get_compressed_archive_path",
                                                 return_value=cls.compressed_archive_path)
        cls.mock_compressed_archive_path.start()

    @classmethod
    def _mock_cgroup(cls):
        # CPU Cgroups compute usage based on /proc/stat and /sys/fs/cgroup/.../cpuacct.stat; use mock data for those
        # files
        original_read_file = fileutil.read_file

        def mock_read_file(filepath, **args):
            if filepath == "/proc/stat":
                filepath = os.path.join(data_dir, "cgroups", "v1", "proc_stat_t0")
            elif filepath.endswith("/cpuacct.stat"):
                filepath = os.path.join(data_dir, "cgroups", "v1", "cpuacct.stat_t0")
            return original_read_file(filepath, **args)

        cls._mock_read_cpu_cgroup_file = patch("azurelinuxagent.common.utils.fileutil.read_file", side_effect=mock_read_file)
        cls._mock_read_cpu_cgroup_file.start()

    @classmethod
    def tearDownClass(cls):
        cls.mock_manifest.stop()
        cls.mock_log_collector_dir.stop()
        cls.mock_truncated_files_dir.stop()
        cls.mock_output_results_file_path.stop()
        cls.mock_compressed_archive_path.stop()
        cls._mock_read_cpu_cgroup_file.stop()

        shutil.rmtree(cls.tmp_dir)

        AgentTestCase.tearDownClass()

    def setUp(self):
        AgentTestCase.setUp(self)
        self._build_test_data()

    def tearDown(self):
        rm_dirs(self.root_collect_dir)
        rm_files(self.compressed_archive_path)
        AgentTestCase.tearDown(self)

    @classmethod
    def _build_test_data(cls):
        """
        Build a dummy file structure which will be used as a foundation for the log collector tests
        """
        cls._create_file_of_specific_size(os.path.join(cls.root_collect_dir, "waagent.log"),
                                          SMALL_FILE_SIZE)  # small text file
        cls._create_file_of_specific_size(os.path.join(cls.root_collect_dir, "waagent.log.1"),
                                          LARGE_FILE_SIZE)  # large text file
        cls._create_file_of_specific_size(os.path.join(cls.root_collect_dir, "waagent.log.2.gz"),
                                          SMALL_FILE_SIZE, binary=True)  # small binary file
        cls._create_file_of_specific_size(os.path.join(cls.root_collect_dir, "waagent.log.3.gz"),
                                          LARGE_FILE_SIZE, binary=True)  # large binary file

        mkdir(os.path.join(cls.root_collect_dir, "another_dir"))
        cls._create_file_of_specific_size(os.path.join(cls.root_collect_dir, "less_important_file"),
                                          SMALL_FILE_SIZE)
        cls._create_file_of_specific_size(os.path.join(cls.root_collect_dir, "another_dir", "least_important_file"),
                                          SMALL_FILE_SIZE)

    @classmethod
    def _build_manifest(cls):
        """
        Files listed in the manifest will be collected, others will be ignored
        """
        files = [
            os.path.join(cls.root_collect_dir, "waagent*"),
            os.path.join(cls.root_collect_dir, "less_important_file*"),
            os.path.join(cls.root_collect_dir, "another_dir", "least_important_file"),
            os.path.join(cls.root_collect_dir, "non_existing_file"),
        ]

        manifest = ""
        for file_entry in files:
            manifest += "copy,{0}\n".format(file_entry)

        return manifest

    @staticmethod
    def _create_file_of_specific_size(file_path, file_size, binary=False):
        binary_descriptor = "b" if binary else ""
        data = b'0' if binary else '0'

        with open(file_path, "w{0}".format(binary_descriptor)) as fh:  # pylint: disable=bad-open-mode
            fh.seek(file_size - 1)
            fh.write(data)

    @staticmethod
    def _truncated_path(normal_path):
        return "truncated_" + normal_path.replace(os.path.sep, "_")

    def _assert_files_are_in_archive(self, expected_files):
        with zipfile.ZipFile(self.compressed_archive_path, "r") as archive:
            archive_files = archive.namelist()

            for file in expected_files:  # pylint: disable=redefined-builtin
                if file.lstrip(os.path.sep) not in archive_files:
                    self.fail("File {0} was supposed to be collected, but is not present in the archive!".format(file))

            # Assert that results file is always present
            if "results.txt" not in archive_files:
                self.fail("File results.txt was supposed to be collected, but is not present in the archive!")

        self.assertTrue(True)  # pylint: disable=redundant-unittest-assert

    def _assert_files_are_not_in_archive(self, unexpected_files):
        with zipfile.ZipFile(self.compressed_archive_path, "r") as archive:
            archive_files = archive.namelist()

            for file in unexpected_files:  # pylint: disable=redefined-builtin
                if file.lstrip(os.path.sep) in archive_files:
                    self.fail("File {0} wasn't supposed to be collected, but is present in the archive!".format(file))

        self.assertTrue(True)  # pylint: disable=redundant-unittest-assert

    def _assert_archive_created(self, archive):
        with open(self.output_results_file_path, "r") as out:
            error_message = out.readlines()[-1]
            self.assertTrue(archive, "Failed to collect logs, error message: {0}".format(error_message))

    def _get_uncompressed_file_size(self, file):  # pylint: disable=redefined-builtin
        with zipfile.ZipFile(self.compressed_archive_path, "r") as archive:
            return archive.getinfo(file.lstrip(os.path.sep)).file_size

    def _get_number_of_files_in_archive(self):
        with zipfile.ZipFile(self.compressed_archive_path, "r") as archive:
            # Exclude results file
            return len(archive.namelist())-1

    def _assert_archive_permissions(self, umask, existing_mode=None):
        collector = LogCollector()
        if existing_mode is not None:
            with open(self.compressed_archive_path, "wb") as archive:
                archive.write(b"previous archive")
            os.chmod(self.compressed_archive_path, existing_mode)

        original_zipfile = zipfile.ZipFile

        def open_archive(archive_file, *args, **kwargs):
            self.assertEqual(0o600, stat.S_IMODE(os.fstat(archive_file.fileno()).st_mode))
            return original_zipfile(archive_file, *args, **kwargs)

        previous_umask = os.umask(umask)
        try:
            with patch("azurelinuxagent.ga.logcollector.zipfile.ZipFile", side_effect=open_archive):
                archive_path, _ = collector.collect_logs_and_get_archive()
            self.assertEqual(0o600, stat.S_IMODE(os.stat(archive_path).st_mode))
            self._assert_files_are_in_archive([os.path.join(self.root_collect_dir, "waagent.log")])
        finally:
            os.umask(previous_umask)

    def test_it_should_create_archive_with_mode_600_with_a_permissive_umask(self):
        self._assert_archive_permissions(umask=0)

    def test_it_should_create_archive_with_mode_600_with_a_restrictive_umask(self):
        self._assert_archive_permissions(umask=0o777)

    def test_it_should_restrict_existing_archive_before_writing_contents(self):
        self._assert_archive_permissions(umask=0, existing_mode=0o777)

    def test_it_should_close_archive_descriptor_when_setting_permissions_fails(self):
        collector = LogCollector()
        with patch("azurelinuxagent.ga.logcollector.os.fchmod", side_effect=OSError("Permission denied")):
            with patch("azurelinuxagent.ga.logcollector.os.close", wraps=os.close) as close:
                with patch("azurelinuxagent.ga.logcollector.zipfile.ZipFile") as open_archive:
                    with self.assertRaises(OSError):
                        collector.collect_logs_and_get_archive()
                    self.assertEqual(0, open_archive.call_count)
                    self.assertEqual(1, close.call_count)

    def test_log_collector_parses_commands_in_manifest(self):
        # Ensure familiar commands are parsed and unknowns are ignored (like diskinfo and malformed entries)
        file_to_collect = os.path.join(self.root_collect_dir, "waagent.log")
        folder_to_list = self.root_collect_dir

        manifest = """
echo,### Test header ###
unknown command
ll,{0}
copy,{1}
diskinfo,""".format(folder_to_list, file_to_collect)

        with patch("azurelinuxagent.ga.logcollector.MANIFEST_NORMAL", manifest):
            log_collector = LogCollector()
            archive, uncompressed_file_size = log_collector.collect_logs_and_get_archive()

        with open(self.output_results_file_path, "r") as fh:
            results = fh.readlines()

        # Assert echo was parsed
        self.assertTrue(any(line.endswith("### Test header ###\n") for line in results))
        # Assert unknown command was reported
        self.assertTrue(any(line.endswith("ERROR Couldn\'t parse \"unknown command\"\n") for line in results))
        # Assert ll was parsed
        self.assertTrue(any("ls -alF {0}".format(folder_to_list) in line for line in results))
        # Assert copy was parsed
        self._assert_archive_created(archive)
        self._assert_files_are_in_archive(expected_files=[file_to_collect])
        self.assertEqual(uncompressed_file_size, os.path.getsize(file_to_collect))

        no_files = self._get_number_of_files_in_archive()
        self.assertEqual(1, no_files, "Expected 1 file in archive, found {0}!".format(no_files))

    def test_log_collector_uses_full_manifest_when_full_mode_enabled(self):
        file_to_collect = os.path.join(self.root_collect_dir, "less_important_file")

        manifest = """
echo,### Test header ###
copy,{0}
""".format(file_to_collect)

        with patch("azurelinuxagent.ga.logcollector.MANIFEST_FULL", manifest):
            log_collector = LogCollector(is_full_mode=True)
            archive, uncompressed_file_size = log_collector.collect_logs_and_get_archive()

        self._assert_archive_created(archive)
        self._assert_files_are_in_archive(expected_files=[file_to_collect])
        self.assertEqual(uncompressed_file_size, os.path.getsize(file_to_collect))

        no_files = self._get_number_of_files_in_archive()
        self.assertEqual(1, no_files, "Expected 1 file in archive, found {0}!".format(no_files))

    def test_log_collector_should_collect_all_files(self):
        # All files in the manifest should be collected, since none of them are over the individual file size limit,
        # and combined they do not cross the archive size threshold.

        log_collector = LogCollector()
        archive, uncompressed_file_size = log_collector.collect_logs_and_get_archive()

        self._assert_archive_created(archive)

        expected_files = [
            os.path.join(self.root_collect_dir, "waagent.log"),
            os.path.join(self.root_collect_dir, "waagent.log.1"),
            os.path.join(self.root_collect_dir, "waagent.log.2.gz"),
            os.path.join(self.root_collect_dir, "waagent.log.3.gz"),
            os.path.join(self.root_collect_dir, "less_important_file"),
            os.path.join(self.root_collect_dir, "another_dir", "least_important_file")
        ]
        self._assert_files_are_in_archive(expected_files)
        expected_total_uncompressed_size = 0
        for file in expected_files:
            expected_total_uncompressed_size += os.path.getsize(file)
        self.assertEqual(uncompressed_file_size, expected_total_uncompressed_size)

        no_files = self._get_number_of_files_in_archive()
        self.assertEqual(6, no_files, "Expected 6 files in archive, found {0}!".format(no_files))

    def test_log_collector_should_truncate_large_text_files_and_ignore_large_binary_files(self):
        # Set the size limit so that some files are too large to collect in full.
        with patch("azurelinuxagent.ga.logcollector._FILE_SIZE_LIMIT", SMALL_FILE_SIZE):
            log_collector = LogCollector()
            archive, uncompressed_file_size = log_collector.collect_logs_and_get_archive()

        self._assert_archive_created(archive)

        expected_files = [
            os.path.join(self.root_collect_dir, "waagent.log"),
            self._truncated_path(os.path.join(self.root_collect_dir, "waagent.log.1")),  # this file should be truncated
            os.path.join(self.root_collect_dir, "waagent.log.2.gz"),
            os.path.join(self.root_collect_dir, "less_important_file"),
            os.path.join(self.root_collect_dir, "another_dir", "least_important_file")
        ]
        unexpected_files = [
            os.path.join(self.root_collect_dir, "waagent.log.3.gz")  # binary files cannot be truncated, ignore it
        ]
        self._assert_files_are_in_archive(expected_files)
        self._assert_files_are_not_in_archive(unexpected_files)
        total_uncompressed_file_size = 0
        for file in expected_files:
            if file.startswith("truncated_"):
                total_uncompressed_file_size += SMALL_FILE_SIZE
            else:
                total_uncompressed_file_size += os.path.getsize(file)
        self.assertEqual(total_uncompressed_file_size, uncompressed_file_size)

        no_files = self._get_number_of_files_in_archive()
        self.assertEqual(5, no_files, "Expected 5 files in archive, found {0}!".format(no_files))

    def test_log_collector_should_prioritize_important_files_if_archive_too_big(self):
        # Set the archive size limit so that not all files can be collected. In that case, files will be added to the
        # archive according to their priority.

        # Specify files that have priority. The list is ordered, where the first entry has the highest priority.
        must_collect_files = [
            os.path.join(self.root_collect_dir, "waagent*"),
            os.path.join(self.root_collect_dir, "less_important_file*")
        ]

        with patch("azurelinuxagent.ga.logcollector._UNCOMPRESSED_ARCHIVE_SIZE_LIMIT", 10 * 1024 * 1024):
            with patch("azurelinuxagent.ga.logcollector._get_must_collect_files", return_value=must_collect_files):
                log_collector = LogCollector()
                archive, uncompressed_file_size = log_collector.collect_logs_and_get_archive()

        self._assert_archive_created(archive)

        expected_files = [
            os.path.join(self.root_collect_dir, "waagent.log"),
            os.path.join(self.root_collect_dir, "waagent.log.1"),
            os.path.join(self.root_collect_dir, "waagent.log.2.gz")
        ]
        unexpected_files = [
            os.path.join(self.root_collect_dir, "waagent.log.3.gz"),
            os.path.join(self.root_collect_dir, "less_important_file"),
            os.path.join(self.root_collect_dir, "another_dir", "least_important_file")
        ]
        self._assert_files_are_in_archive(expected_files)
        self._assert_files_are_not_in_archive(unexpected_files)
        expected_total_uncompressed_size = 0
        for file in expected_files:
            expected_total_uncompressed_size += os.path.getsize(file)
        self.assertEqual(uncompressed_file_size, expected_total_uncompressed_size)

        no_files = self._get_number_of_files_in_archive()
        self.assertEqual(3, no_files, "Expected 3 files in archive, found {0}!".format(no_files))

        # Second collection, if a file got deleted, delete it from the archive and add next file on the priority list
        # if there is enough space.
        rm_files(os.path.join(self.root_collect_dir, "waagent.log.3.gz"))

        with patch("azurelinuxagent.ga.logcollector._UNCOMPRESSED_ARCHIVE_SIZE_LIMIT", 10 * 1024 * 1024):
            with patch("azurelinuxagent.ga.logcollector._get_must_collect_files", return_value=must_collect_files):
                second_archive, second_uncompressed_file_size = log_collector.collect_logs_and_get_archive()

        expected_files = [
            os.path.join(self.root_collect_dir, "waagent.log"),
            os.path.join(self.root_collect_dir, "waagent.log.1"),
            os.path.join(self.root_collect_dir, "waagent.log.2.gz"),
            os.path.join(self.root_collect_dir, "less_important_file"),
            os.path.join(self.root_collect_dir, "another_dir", "least_important_file")
        ]
        unexpected_files = [
            os.path.join(self.root_collect_dir, "waagent.log.3.gz")
        ]
        self._assert_files_are_in_archive(expected_files)
        self._assert_files_are_not_in_archive(unexpected_files)
        expected_total_uncompressed_size = 0
        for file in expected_files:
            expected_total_uncompressed_size += os.path.getsize(file)
        self.assertEqual(second_uncompressed_file_size, expected_total_uncompressed_size)

        self._assert_archive_created(second_archive)

        no_files = self._get_number_of_files_in_archive()
        self.assertEqual(5, no_files, "Expected 5 files in archive, found {0}!".format(no_files))

    def test_log_collector_should_update_archive_when_files_are_new_or_modified_or_deleted(self):
        # Ensure the archive reflects the state of files on the disk at collection time. If a file was updated, it
        # needs to be updated in the archive, deleted if removed from disk, and added if not previously seen.
        log_collector = LogCollector()
        first_archive, first_uncompressed_file_size = log_collector.collect_logs_and_get_archive()
        self._assert_archive_created(first_archive)

        # Everything should be in the archive
        expected_files = [
            os.path.join(self.root_collect_dir, "waagent.log"),
            os.path.join(self.root_collect_dir, "waagent.log.1"),
            os.path.join(self.root_collect_dir, "waagent.log.2.gz"),
            os.path.join(self.root_collect_dir, "waagent.log.3.gz"),
            os.path.join(self.root_collect_dir, "less_important_file"),
            os.path.join(self.root_collect_dir, "another_dir", "least_important_file")
        ]
        self._assert_files_are_in_archive(expected_files)
        expected_total_uncompressed_size = 0
        for file in expected_files:
            expected_total_uncompressed_size += os.path.getsize(file)
        self.assertEqual(first_uncompressed_file_size, expected_total_uncompressed_size)

        no_files = self._get_number_of_files_in_archive()
        self.assertEqual(6, no_files, "Expected 6 files in archive, found {0}!".format(no_files))

        # Update a file and its last modified time to ensure the last modified time and last collection time are not
        # the same in this test
        file_to_update = os.path.join(self.root_collect_dir, "waagent.log")
        self._create_file_of_specific_size(file_to_update, LARGE_FILE_SIZE)  # update existing file
        new_time = os.path.getmtime(file_to_update) + 5
        os.utime(file_to_update, (new_time, new_time))

        # Create a new file (that is covered by the manifest and will be collected) and delete a file
        self._create_file_of_specific_size(os.path.join(self.root_collect_dir, "less_important_file.1"),
                                           LARGE_FILE_SIZE)
        rm_files(os.path.join(self.root_collect_dir, "waagent.log.1"))

        second_archive, second_uncompressed_file_size = log_collector.collect_logs_and_get_archive()
        self._assert_archive_created(second_archive)

        expected_files = [
            os.path.join(self.root_collect_dir, "waagent.log"),
            os.path.join(self.root_collect_dir, "waagent.log.2.gz"),
            os.path.join(self.root_collect_dir, "waagent.log.3.gz"),
            os.path.join(self.root_collect_dir, "less_important_file"),
            os.path.join(self.root_collect_dir, "less_important_file.1"),
            os.path.join(self.root_collect_dir, "another_dir", "least_important_file")
        ]
        unexpected_files = [
            os.path.join(self.root_collect_dir, "waagent.log.1")
        ]
        self._assert_files_are_in_archive(expected_files)
        self._assert_files_are_not_in_archive(unexpected_files)
        expected_total_uncompressed_size = 0
        for file in expected_files:
            expected_total_uncompressed_size += os.path.getsize(file)
        self.assertEqual(second_uncompressed_file_size, expected_total_uncompressed_size)

        file = os.path.join(self.root_collect_dir, "waagent.log")  # pylint: disable=redefined-builtin
        new_file_size = self._get_uncompressed_file_size(file)
        self.assertEqual(LARGE_FILE_SIZE, new_file_size, "File {0} hasn't been updated! Size in archive is {1}, but "
                                                          "should be {2}.".format(file, new_file_size, LARGE_FILE_SIZE))

        no_files = self._get_number_of_files_in_archive()
        self.assertEqual(6, no_files, "Expected 6 files in archive, found {0}!".format(no_files))

    def test_log_collector_should_clean_up_uncollected_truncated_files(self):
        # Make sure that truncated files that are no longer needed are cleaned up. If an existing truncated file
        # from a previous run is not collected in the current run, it should be deleted to free up space.

        # Specify files that have priority. The list is ordered, where the first entry has the highest priority.
        must_collect_files = [
            os.path.join(self.root_collect_dir, "waagent*")
        ]

        # Set the archive size limit so that not all files can be collected. In that case, files will be added to the
        # archive according to their priority.
        # Set the size limit so that only two files can be collected, of which one needs to be truncated.
        with patch("azurelinuxagent.ga.logcollector._UNCOMPRESSED_ARCHIVE_SIZE_LIMIT", 2 * SMALL_FILE_SIZE):
            with patch("azurelinuxagent.ga.logcollector._get_must_collect_files", return_value=must_collect_files):
                with patch("azurelinuxagent.ga.logcollector._FILE_SIZE_LIMIT", SMALL_FILE_SIZE):
                    log_collector = LogCollector()
                    archive, uncompressed_file_size = log_collector.collect_logs_and_get_archive()

        self._assert_archive_created(archive)

        expected_files = [
            os.path.join(self.root_collect_dir, "waagent.log"),
            self._truncated_path(os.path.join(self.root_collect_dir, "waagent.log.1")),  # this file should be truncated
        ]
        self._assert_files_are_in_archive(expected_files)
        expected_total_uncompressed_size = 0
        for file in expected_files:
            if file.startswith("truncated_"):
                expected_total_uncompressed_size += SMALL_FILE_SIZE
            else:
                expected_total_uncompressed_size += os.path.getsize(file)
        self.assertEqual(uncompressed_file_size, expected_total_uncompressed_size)

        no_files = self._get_number_of_files_in_archive()
        self.assertEqual(2, no_files, "Expected 2 files in archive, found {0}!".format(no_files))

        # Remove the original file so it is not collected anymore. In the next collection, the truncated file should be
        # removed both from the archive and from the filesystem.
        rm_files(os.path.join(self.root_collect_dir, "waagent.log.1"))

        with patch("azurelinuxagent.ga.logcollector._UNCOMPRESSED_ARCHIVE_SIZE_LIMIT", 2 * SMALL_FILE_SIZE):
            with patch("azurelinuxagent.ga.logcollector._get_must_collect_files", return_value=must_collect_files):
                with patch("azurelinuxagent.ga.logcollector._FILE_SIZE_LIMIT", SMALL_FILE_SIZE):
                    log_collector = LogCollector()
                    second_archive, second_uncompressed_file_size = log_collector.collect_logs_and_get_archive()

        expected_files = [
            os.path.join(self.root_collect_dir, "waagent.log"),
            os.path.join(self.root_collect_dir, "waagent.log.2.gz"),
        ]
        unexpected_files = [
            self._truncated_path(os.path.join(self.root_collect_dir, "waagent.log.1"))
        ]
        self._assert_files_are_in_archive(expected_files)
        self._assert_files_are_not_in_archive(unexpected_files)
        expected_total_uncompressed_size = 0
        for file in expected_files:
            if file.startswith("truncated_"):
                expected_total_uncompressed_size += SMALL_FILE_SIZE
            else:
                expected_total_uncompressed_size += os.path.getsize(file)
        self.assertEqual(second_uncompressed_file_size, expected_total_uncompressed_size)

        self._assert_archive_created(second_archive)

        no_files = self._get_number_of_files_in_archive()
        self.assertEqual(2, no_files, "Expected 2 files in archive, found {0}!".format(no_files))

        truncated_files = os.listdir(self.truncated_files_dir)
        self.assertEqual(0, len(truncated_files), "Uncollected truncated file waagent.log.1 should have been deleted!")
