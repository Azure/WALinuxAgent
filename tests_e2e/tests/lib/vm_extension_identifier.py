# Microsoft Azure Linux Agent
#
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

from typing import Any, Dict, List


class VmExtensionIdentifier(object):
    """
    Represents the information that identifies an extension to the ARM APIs

        publisher - e.g. Microsoft.Azure.Extensions
        type      - e.g. CustomScript
        version   - e.g. 2.1, 2.*
        name      - arbitrary name for the extension ARM resource
    """
    def __init__(self, publisher: str, ext_type: str, version: str):
        self.publisher: str = publisher
        self.type: str = ext_type
        self.version: str = version

    unsupported_distros: Dict[str, List[str]] = {
        "Microsoft.OSTCExtensions.VMAccessForLinux": ["flatcar", "sles_16"],
        "Microsoft.Azure.Monitor.AzureMonitorLinuxAgent": ["flatcar", "mariner_1", "ubuntu_2404", "sles_15", "rhel_10", "almalinux_10", "oracle_10"],
        "Microsoft.GuestConfiguration.ConfigurationforLinux": ["flatcar"],
        # TODO: Remove azurelinux_4 and sles_16 once AzureSecurityLinuxAgent supports Azure Linux 4 and SUSE 16.
        "Microsoft.Azure.Security.Monitoring.AzureSecurityLinuxAgent": ["flatcar", "azurelinux_4", "sles_16"],
        # RunCommandHandlerLinux v1.3.30+ does not support OpenSSL version < 1.1.1. centos_79, redhat_79, and ubuntu_1604 do not meet the OpenSSL requirement for RunCommandHandlerLinux.
        "Microsoft.CPlat.Core.RunCommandHandlerLinux": ["centos_79", "redhat_79", "ubuntu_1604"]
    }

    # Distros on which the latest minor version of the extension fails. On these distros, tests must use the version in the
    # VmExtensionIdentifier with auto_upgrade_minor_version=False.
    version_pinned_distros: Dict[str, List[str]] = {
        # CustomScript 2.1.23+ does not support OpenSSL version < 1.1.1. centos_75, centos_79, redhat_79, and ubuntu_1604 do not meet the
        # OpenSSL requirement for CustomScript 2.1.23+, so CustomScript should be pinned to 2.0 on those distros to avoid extension failure.
        "Microsoft.Azure.Extensions.CustomScript": ["centos_75", "centos_79", "redhat_79", "ubuntu_1604"]
    }

    def has_version_pinned_distros(self) -> bool:
        """
        Returns true if the extension must be pinned to a specific version on some distros
        """
        return (self.publisher + "." + self.type) in VmExtensionIdentifier.version_pinned_distros

    def requires_version_pin(self, system_info: str) -> bool:
        """
        Returns true if the extension must be pinned to the version in this identifier (i.e. auto_upgrade_minor_version=False)
        on the distro in the provided system info
        """
        ext_pinned_distros = VmExtensionIdentifier.version_pinned_distros.get(self.publisher + "." + self.type)
        return ext_pinned_distros is not None and any(distro in system_info for distro in ext_pinned_distros)

    def pin_version_in_templates(self, extensions: List[Dict[str, Any]], system_info: str) -> None:
        """
        If the extension must be pinned on the distro in the provided system info, updates its definitions in the given ARM
        template extensions to use the version in this identifier with autoUpgradeMinorVersion=False
        """
        if not self.requires_version_pin(system_info):
            return
        for ext in extensions:
            properties = ext["properties"]
            if properties.get("publisher") == self.publisher and properties.get("type") == self.type:
                properties["typeHandlerVersion"] = self.version
                properties["autoUpgradeMinorVersion"] = False

    def supports_distro(self, system_info: str) -> bool:
        """
        Returns true if an unsupported distro name for the extension is found in the provided system info
        """
        ext_unsupported_distros = VmExtensionIdentifier.unsupported_distros.get(self.publisher + "." + self.type)
        if ext_unsupported_distros is not None and any(distro in system_info for distro in ext_unsupported_distros):
            return False
        return True

    def __str__(self):
        return f"{self.publisher}.{self.type}"


class VmExtensionIds(object):
    """
    A set of extensions used by the tests, listed here for convenience (easy to reference them by name).

    Only the major version is specified, and the minor version is set to 0 (set autoUpgradeMinorVersion to True in the call to enable
    to use the latest version)
    """
    AzureMonitorLinuxAgent: VmExtensionIdentifier = VmExtensionIdentifier(publisher='Microsoft.Azure.Monitor', ext_type='AzureMonitorLinuxAgent', version="1.5")
    AzureSecurityLinuxAgent: VmExtensionIdentifier = VmExtensionIdentifier(publisher='Microsoft.Azure.Security.Monitoring', ext_type='AzureSecurityLinuxAgent', version="2.0")
    CustomScript: VmExtensionIdentifier = VmExtensionIdentifier(publisher='Microsoft.Azure.Extensions', ext_type='CustomScript', version="2.0")
    GATestExtension: VmExtensionIdentifier = VmExtensionIdentifier(publisher='Microsoft.Azure.Extensions.Edp', ext_type='GATestExtGo', version="1.2")
    GuestAgentDcrTestExtension: VmExtensionIdentifier = VmExtensionIdentifier(publisher='Microsoft.Azure.TestExtensions.Edp', ext_type='GuestAgentDcrTest', version='1.0')
    GuestConfig: VmExtensionIdentifier = VmExtensionIdentifier(publisher='Microsoft.GuestConfiguration', ext_type='ConfigurationforLinux', version="1.0")
    Hibernate: VmExtensionIdentifier = VmExtensionIdentifier(publisher='Microsoft.CPlat.Core', ext_type='LinuxHibernateExtension', version="1.0")
    # Older run command extension, still used by the Portal as of Dec 2022
    RunCommand: VmExtensionIdentifier = VmExtensionIdentifier(publisher='Microsoft.CPlat.Core', ext_type='RunCommandLinux', version="1.0")
    # New run command extension, with support for multi-config
    RunCommandHandler: VmExtensionIdentifier = VmExtensionIdentifier(publisher='Microsoft.CPlat.Core', ext_type='RunCommandHandlerLinux', version="1.0")
    VmAccess: VmExtensionIdentifier = VmExtensionIdentifier(publisher='Microsoft.OSTCExtensions', ext_type='VMAccessForLinux', version="1.0")
