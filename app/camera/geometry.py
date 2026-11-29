"""Shared geometry primitives and Windows helpers for the camera subsystem."""

import ctypes
from ctypes import wintypes
from dataclasses import dataclass
from pathlib import Path
import sys


if getattr(sys, "frozen", False):
    ROOT = Path(sys.executable).resolve().parent
else:
    ROOT = Path(__file__).resolve().parents[2]

WIDTH, HEIGHT = 960, 540


@dataclass(frozen=True)
class Zone:
    left: int
    top: int
    right: int
    bottom: int

    def contains(self, x: int, y: int) -> bool:
        return self.left <= x < self.right and self.top <= y < self.bottom

    def overlaps(self, other: "Zone") -> bool:
        return (
            self.left < other.right and other.left < self.right
            and self.top < other.bottom and other.top < self.bottom
        )


def foot(box: tuple[int, int, int, int]) -> tuple[int, int]:
    x1, _, x2, y2 = box
    return (x1 + x2) // 2, min(y2, HEIGHT - 1)


def restore_camera_window(title: str) -> None:
    user32 = ctypes.windll.user32
    user32.FindWindowW.argtypes = (wintypes.LPCWSTR, wintypes.LPCWSTR)
    user32.FindWindowW.restype = wintypes.HWND
    user32.IsIconic.argtypes = (wintypes.HWND,)
    user32.ShowWindow.argtypes = (wintypes.HWND, ctypes.c_int)
    hwnd = user32.FindWindowW(None, title)
    if not hwnd:
        raise RuntimeError(f"Open the camera window '{title}' first")
    if user32.IsIconic(hwnd):
        user32.ShowWindow(hwnd, 9)
