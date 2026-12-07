"""Development settings: overlays base.py with debug-friendly defaults."""

from .base import *

DEBUG = True

if not ALLOWED_HOSTS:
    ALLOWED_HOSTS = ["*"]
