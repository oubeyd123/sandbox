"""The hypervisors Fennec can use. Each is a module with the same functions (see vm.py)."""

import vm
import vm_kvm

ALL = {"virtualbox": vm, "kvm": vm_kvm}


def by_serial(module):
    """Does its VM get the job on a disc and report through the serial port, without a network?"""
    return hasattr(module, "prepare_run")


NEEDS_AGENT_API = "Fennec was started for KVM only. To use VirtualBox, restart it with --vm virtualbox"


def unavailable(module, agent_api=True):
    """Why it cannot be used now, or None. agent_api: the API for agents with a network is running."""
    return module.unavailable() or (None if agent_api or by_serial(module) else NEEDS_AGENT_API)


def choices(agent_api=True):
    """For the dashboard: every hypervisor, and why it cannot be used on this PC."""
    return [{"id": name, "label": module.LABEL, "unavailable": unavailable(module, agent_api),
             "max_timeout": max_timeout(module)} for name, module in ALL.items()]


BOOT_SHARE = 120  # seconds of the limit for the whole run kept for Windows to start


def max_timeout(module):
    """The longest observation this hypervisor's limit for the whole run leaves room for."""
    limit = getattr(module, "RUN_LIMIT", None)
    return limit - BOOT_SHARE if limit else 3600


def default():
    """The first one this PC can use; VirtualBox if none can, so its error message shows."""
    return next((name for name, module in ALL.items() if not module.unavailable()), "virtualbox")


def name_of(module):
    return next((name for name, known in ALL.items() if known is module), None)
