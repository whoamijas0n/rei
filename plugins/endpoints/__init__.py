"""
REI - Endpoint PC Diagnostic Plugins Package (USB HID Rubber Ducky)
"""

from .base import (
    BaseEndpointHIDPlugin,
    ENDPOINT_AUDIT_KEYS,
    ENDPOINT_CATEGORY_SPECS,
    ENDPOINT_MENU_CATEGORIES,
    EndpointCategory,
    EndpointCategorySpec,
    get_category_report_label,
    get_category_spec,
    get_category_timeout,
    normalize_endpoint_category,
)
from .hid_windows import WindowsHIDPlugin, WindowsPayloadGenerator
from .hid_linux import LinuxHIDPlugin, LinuxPayloadGenerator

__all__ = [
    "BaseEndpointHIDPlugin",
    "ENDPOINT_AUDIT_KEYS",
    "ENDPOINT_CATEGORY_SPECS",
    "ENDPOINT_MENU_CATEGORIES",
    "EndpointCategory",
    "EndpointCategorySpec",
    "get_category_report_label",
    "get_category_spec",
    "get_category_timeout",
    "normalize_endpoint_category",
    "WindowsHIDPlugin",
    "WindowsPayloadGenerator",
    "LinuxHIDPlugin",
    "LinuxPayloadGenerator",
]
