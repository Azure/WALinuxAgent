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
import copy
import errno
import threading
import time

from azurelinuxagent.common import logger
from azurelinuxagent.common.event import report_metric
from azurelinuxagent.common.osutil import get_osutil
from azurelinuxagent.ga.cgroupcontroller import MetricValue, MetricsCategory, MetricsCounter
from azurelinuxagent.ga.cpucontroller import _CpuController
from azurelinuxagent.common.future import ustr


def get_system_memory_metrics(osutil):
    used_mem, available_mem = osutil.get_used_and_available_system_memory()
    return [
        MetricValue(MetricsCategory.MEMORY_CATEGORY, MetricsCounter.USED_MEM, "", used_mem),
        MetricValue(MetricsCategory.MEMORY_CATEGORY, MetricsCounter.AVAILABLE_MEM, "", available_mem)
    ]


class CGroupsTelemetry(object):
    """
    """
    _tracked = {}
    _rlock = threading.RLock()

    @staticmethod
    def _get_tracking_id(cgroup_controller):
        controller_type = cgroup_controller.get_controller_type()
        # Since the path is same for all controllers in v2, we need to differentiate to track them separately
        tracking_id = "{0}:{1}".format(controller_type, cgroup_controller.path)
        return tracking_id

    @staticmethod
    def track_cgroup_controller(cgroup_controller):
        """
        Adds the given item to the dictionary of tracked cgroup controllers
        """
        if isinstance(cgroup_controller, _CpuController):
            # set the current cpu usage
            cgroup_controller.initialize_cpu_usage()

        with CGroupsTelemetry._rlock:
            tracking_id = CGroupsTelemetry._get_tracking_id(cgroup_controller)
            if not CGroupsTelemetry.is_tracked(tracking_id):
                CGroupsTelemetry._tracked[tracking_id] = cgroup_controller
                logger.info("Started tracking {0} cgroup {1}", cgroup_controller.get_controller_type(), cgroup_controller)

    @staticmethod
    def is_tracked(path):
        """
        Returns true if the given item is in the list of tracked items
        O(1) operation.
        """
        with CGroupsTelemetry._rlock:
            if path in CGroupsTelemetry._tracked:
                return True

        return False

    @staticmethod
    def stop_tracking(cgroup):
        """
        Stop tracking the cgroups for the given path
        """
        with CGroupsTelemetry._rlock:
            tracking_id = CGroupsTelemetry._get_tracking_id(cgroup)
            if tracking_id in CGroupsTelemetry._tracked:
                CGroupsTelemetry._tracked.pop(tracking_id)
                logger.info("Stopped tracking {0} cgroup {1}", cgroup.get_controller_type(), cgroup)

    @staticmethod
    def poll_all_tracked():
        metrics = []
        inactive_controllers = []
        with CGroupsTelemetry._rlock:
            for controller in CGroupsTelemetry._tracked.values():
                try:
                    metrics.extend(controller.get_tracked_metrics())
                except Exception as e:
                    # There can be scenarios when the CGroup has been deleted by the time we are fetching the values
                    # from it. This would raise IOError with file entry not found (ERRNO: 2). We do not want to log
                    # every occurrences of such case as it would be very verbose. We do want to log all the other
                    # exceptions which could occur, which is why we do a periodic log for all the other errors.
                    if not isinstance(e, (IOError, OSError)) or e.errno != errno.ENOENT:  # pylint: disable=E1101
                        logger.periodic_warn(logger.EVERY_HOUR, '[PERIODIC] Could not collect metrics for cgroup '
                                                                '{0}. Error : {1}'.format(controller.name, ustr(e)))
                if not controller.is_active():
                    inactive_controllers.append(controller)
            for inactive_controller in inactive_controllers:
                CGroupsTelemetry.stop_tracking(inactive_controller)

        return metrics

    @staticmethod
    def reset():
        with CGroupsTelemetry._rlock:
            CGroupsTelemetry._tracked.clear()  # emptying the dictionary


class ResourceUsageScope(object):
    """
    Measures cgroup and system counters without advancing the monitor's CPU baselines.

    Measurements cover the entire cgroup, including concurrent agent activity.
    """
    def __init__(self, phase):
        self._phase = phase
        self._controllers = []
        self._start = None
        self._clock = getattr(time, "monotonic", time.time)

    def __enter__(self):
        with CGroupsTelemetry._rlock:
            controllers = [copy.copy(controller) for controller in CGroupsTelemetry._tracked.values()]
        for controller in controllers:
            try:
                # Prime the private copies at the phase boundary, not the last monitor poll.
                controller.get_tracked_metrics()
                self._controllers.append(controller)
            except Exception as error:
                logger.periodic_warn(logger.EVERY_HOUR,
                                     "ResourceUsage OTel=enabled phase={0}: cannot sample {1}: {2}",
                                     self._phase, controller.name, ustr(error))
        if not self._controllers:
            logger.periodic_warn(logger.EVERY_HOUR,
                                 "ResourceUsage OTel=enabled phase={0}: no tracked cgroup counters are available",
                                 self._phase)
        self._start = self._clock()
        return self

    def __exit__(self, exception_type, exception, traceback):
        elapsed = self._clock() - self._start
        metrics = []
        for controller in self._controllers:
            try:
                metrics.extend(controller.get_tracked_metrics())
            except Exception as error:
                logger.periodic_warn(logger.EVERY_HOUR,
                                     "ResourceUsage OTel=enabled phase={0}: cannot sample {1}: {2}",
                                     self._phase, controller.name, ustr(error))
        try:
            metrics.extend(get_system_memory_metrics(get_osutil()))
        except Exception as error:
            logger.periodic_warn(logger.EVERY_HOUR,
                                 "ResourceUsage OTel=enabled phase={0}: cannot sample system memory: {1}",
                                 self._phase, ustr(error))
        for metric in metrics:
            try:
                instance = "{0}/otel=enabled/phase={1}".format(metric.instance, self._phase)
                report_metric(metric.category, metric.counter, instance, metric.value)
                logger.info("ResourceUsage OTel=enabled phase={0} scope={1} instance={2} "
                            "category={3} counter={4} value={5} elapsed_seconds={6:.6f} exception_type={7}",
                            self._phase, "system" if metric.instance == "" else "cgroup", metric.instance,
                            metric.category, metric.counter, metric.value,
                            elapsed, "none" if exception_type is None else exception_type.__name__)
            except Exception as error:
                logger.periodic_warn(logger.EVERY_HOUR,
                                     "ResourceUsage OTel=enabled phase={0}: cannot report {1}: {2}",
                                     self._phase, metric.instance, ustr(error))
        return False