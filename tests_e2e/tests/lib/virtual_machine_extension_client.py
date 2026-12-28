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

#
# This module includes facilities to execute VM extension operations (enable, remove, etc).
#
import json
import time
import uuid

from assertpy import assert_that, soft_assertions
from typing import Any, Callable, Dict

from azure.mgmt.compute import ComputeManagementClient
from azure.mgmt.compute.models import VirtualMachineExtension, VirtualMachineExtensionInstanceView

from tests_e2e.tests.lib.azure_sdk_client import AzureSdkClient
from tests_e2e.tests.lib.vm_extension_identifier import VmExtensionIdentifier
from tests_e2e.tests.lib.logging import log
from tests_e2e.tests.lib.retry import execute_with_retry
from tests_e2e.tests.lib.virtual_machine_client import VirtualMachineClient


class VirtualMachineExtensionClient(AzureSdkClient):
    """
    Client for operations virtual machine extensions.
    """
    def __init__(self, vm: VirtualMachineClient, extension: VmExtensionIdentifier, resource_name: str = None, distro: str = None):
        """
        'distro' is the output of get_distro.py on the test VM. enable() uses it to pin the extension to the version in its
        identifier on distros where the latest minor version is not supported (see VmExtensionIdentifier.requires_version_pin).
        It is required for extensions that are pinned on some distros.
        """
        if distro is None and extension.has_version_pinned_distros():
            raise ValueError(f"The distro must be provided for {extension}, since it is pinned to a specific version on some distros")
        super().__init__()
        self._vm: VirtualMachineClient = vm
        self._identifier = extension
        self._distro = distro
        self._resource_name = resource_name or extension.type
        self._compute_client: ComputeManagementClient = AzureSdkClient.create_client(ComputeManagementClient, self._vm.cloud, self._vm.subscription)

    @property
    def extension_id(self) -> VmExtensionIdentifier:
        return self._identifier

    def get_instance_view(self) -> VirtualMachineExtensionInstanceView:
        """
        Retrieves the instance view of the extension
        """
        log.info("Retrieving instance view for %s...", self._identifier)

        return execute_with_retry(lambda: self._compute_client.virtual_machine_extensions.get(
            resource_group_name=self._vm.resource_group,
            vm_name=self._vm.name,
            vm_extension_name=self._resource_name,
            expand="instanceView"
        ).instance_view)

    def enable(
        self,
        settings: Dict[str, Any] = None,
        protected_settings: Dict[str, Any] = None,
        auto_upgrade_minor_version: bool = True,
        force_update: bool = False,
        force_update_tag: str = None,
        timeout: int = AzureSdkClient._DEFAULT_TIMEOUT
    ) -> None:
        """
        Performs an enable operation on the extension.

        NOTE: 'force_update' is not a parameter of the actual ARM API. It is provided here for convenience: If set to True,
              the 'force_update_tag' can be left unspecified and this method will generate a random tag.

        If the extension must be pinned on the distro given to the constructor, 'auto_upgrade_minor_version' is always set to False.
        """
        if auto_upgrade_minor_version and self._identifier.requires_version_pin(self._distro):
            log.warning("%s is pinned to version %s on distro '%s'; setting auto_upgrade_minor_version to False", self._identifier, self._identifier.version, self._distro)
            auto_upgrade_minor_version = False

        if force_update_tag is not None and not force_update:
            raise ValueError("If force_update_tag is provided then force_update must be set to true")

        if force_update and force_update_tag is None:
            force_update_tag = str(uuid.uuid4())

        extension_parameters = VirtualMachineExtension(
            publisher=self._identifier.publisher,
            location=self._vm.location,
            type_properties_type=self._identifier.type,
            type_handler_version=self._identifier.version,
            auto_upgrade_minor_version=auto_upgrade_minor_version,
            settings=settings,
            protected_settings=protected_settings,
            force_update_tag=force_update_tag)

        # Hide the protected settings from logging
        if protected_settings is not None:
            extension_parameters.protected_settings = "*****[REDACTED]*****"
        log.info("Enabling %s", self._identifier)
        log.info("%s", extension_parameters)
        # Now set the actual protected settings before invoking the extension
        extension_parameters.protected_settings = protected_settings

        result: VirtualMachineExtension = self._execute_async_operation(
            lambda: self._compute_client.virtual_machine_extensions.begin_create_or_update(
                self._vm.resource_group,
                self._vm.name,
                self._resource_name,
                extension_parameters),
            operation_name=f"Enable {self._identifier}",
            timeout=timeout)

        log.info("Provisioning state: %s", result.provisioning_state)

    def delete(self, timeout: int = AzureSdkClient._DEFAULT_TIMEOUT, wait: bool = True) -> None:
        """
        Performs a delete operation on the extension, optionally without waiting for completion.
        """
        def begin_delete():
            return self._compute_client.virtual_machine_extensions.begin_delete(
                self._vm.resource_group,
                self._vm.name,
                self._resource_name)

        if wait:
            self._execute_async_operation(begin_delete, operation_name=f"Delete {self._identifier}", timeout=timeout)
        else:
            log.info("Starting delete of %s without waiting for completion", self._identifier)
            execute_with_retry(begin_delete)

    def assert_instance_view(
            self,
            expected_status_code: str = "ProvisioningState/succeeded",
            expected_version: str = None,
            expected_message: str = None,
            assert_function: Callable[[VirtualMachineExtensionInstanceView], None] = None
    ) -> None:
        """
        Asserts that the extension's instance view matches the given expected values. If 'expected_version' and/or 'expected_message'
        are omitted, they are not validated.

        If 'assert_function' is provided, it is invoked passing as parameter the instance view. This function can be used to perform
        additional validations.
        """
        # Sometimes we get incomplete instance view with only 'name' property which causes issues during assertions.
        # Retry attempt to get instance view if only 'name' property is populated.
        attempt = 1
        instance_view = self.get_instance_view()
        while instance_view.name is not None and instance_view.type_handler_version is None and instance_view.statuses is None and attempt < 3:
            delay_seconds = 30
            log.info("Instance view is incomplete: %s\nRetrying attempt after %s secs delay to get instance view...", instance_view.serialize(), delay_seconds)
            time.sleep(delay_seconds)
            instance_view = self.get_instance_view()
            attempt += 1
        log.info("Instance view:\n%s", json.dumps(instance_view.serialize(), indent=4))

        with soft_assertions():
            if expected_version is not None:
                # Compare only the major and minor versions (i.e. the first 2 items in the result of split())
                installed_version = instance_view.type_handler_version
                assert_that(expected_version.split(".")[0:2]).described_as("Unexpected extension version").is_equal_to(installed_version.split(".")[0:2])

            assert_that(instance_view.statuses).described_as(f"Expected 1 status, got: {instance_view.statuses}").is_length(1)
            status = instance_view.statuses[0]

            if expected_message is not None:
                assert_that(expected_message in status.message).described_as(f"{expected_message} should be in the InstanceView message ({status.message})").is_true()

            assert_that(status.code).described_as("InstanceView status code").is_equal_to(expected_status_code)

            if assert_function is not None:
                assert_function(instance_view)

        log.info("The instance view matches the expected values")

    def __str__(self):
        return f"{self._identifier}"




