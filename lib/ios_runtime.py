"""iOS-specific runtime helpers (Pythonista 3 / a-Shell on iOS 26+).

All entry points are no-ops when the iOS-only modules (`console`, `objc_util`)
are unavailable, so the rest of the codebase can call them unconditionally.
"""

from __future__ import annotations

import logging
import sys

logger = logging.getLogger(__name__)

_BG_TASK_ID: int | None = None
_UIBackgroundTaskInvalid = 0  # Apple constant; numerically 0 on all iOS releases.


def is_ios() -> bool:
    return sys.platform == "ios" or "Pythonista" in sys.executable


def disable_idle_timer() -> None:
    """Prevent the screen from auto-locking while the proxy is running."""
    try:
        import console  # type: ignore[import-not-found]
        from objc_util import on_main_thread  # type: ignore[import-not-found]
    except ImportError:
        return
    try:
        on_main_thread(console.set_idle_timer_disabled)(True)
    except Exception as e:  # pragma: no cover - defensive on host quirks
        logger.warning("disable_idle_timer failed: %s", e)


def begin_background_task(name: str = "ios-socks5") -> None:
    """Request extended background execution via UIApplication.

    iOS grants a finite background runtime budget (typically ~30s, sometimes
    longer on iOS 26 if the app is "frequently used"). When the budget is about
    to expire the system invokes our expiration handler; we just end the task
    cleanly so iOS does not force-kill the process.
    """
    global _BG_TASK_ID

    try:
        from objc_util import ObjCClass, ObjCBlock  # type: ignore[import-not-found]
        from ctypes import c_void_p, c_uint64
    except ImportError:
        return

    if _BG_TASK_ID is not None:
        return

    try:
        UIApplication = ObjCClass("UIApplication")
        app = UIApplication.sharedApplication()

        def _expire(_block):
            end_background_task()

        handler = ObjCBlock(_expire, restype=None, argtypes=[c_void_p])
        task_id = app.beginBackgroundTaskWithName_expirationHandler_(name, handler)
        if isinstance(task_id, int) and task_id != _UIBackgroundTaskInvalid:
            _BG_TASK_ID = task_id
            logger.info("iOS background task started (id=%d)", task_id)
        else:
            logger.warning("iOS refused background task request")
    except Exception as e:  # pragma: no cover - defensive on host quirks
        logger.warning("begin_background_task failed: %s", e)


def end_background_task() -> None:
    global _BG_TASK_ID
    if _BG_TASK_ID is None:
        return
    try:
        from objc_util import ObjCClass  # type: ignore[import-not-found]

        UIApplication = ObjCClass("UIApplication")
        UIApplication.sharedApplication().endBackgroundTask_(_BG_TASK_ID)
    except Exception as e:  # pragma: no cover
        logger.warning("end_background_task failed: %s", e)
    finally:
        _BG_TASK_ID = None
