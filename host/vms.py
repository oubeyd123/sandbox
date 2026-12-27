"""The hypervisors Fennec can use. Each is a module with the same functions (see vm.py)."""

import vm
import vm_kvm

ALL = {"virtualbox": vm, "kvm": vm_kvm}


def choices():
    """For the dashboard: every hypervisor, and why it cannot be used on this PC."""
    return [{"id": name, "label": module.LABEL, "unavailable": module.unavailable(),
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
