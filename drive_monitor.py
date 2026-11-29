import ctypes
import csv
import hashlib
import os
import queue
import stat
import threading
import time
import uuid
from collections import deque
from datetime import datetime

from PySide6.QtCore import QCoreApplication, QProcess, QSettings, Qt, QTimer, QUrl
from PySide6.QtGui import (
    QBrush,
    QColor,
    QDesktopServices,
    QFont,
    QFontDatabase,
    QIcon,
    QLinearGradient,
    QPainter,
    QPainterPath,
    QPen,
    QPixmap,
)
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QCheckBox,
    QFileDialog,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QListWidget,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)


MAX_VISIBLE_EVENTS = 5000
MAX_PENDING_UI_MESSAGES = 64
MAX_MESSAGES_PER_UI_TICK = 4
EVENTS_PER_UI_BATCH = 32
RANSOMWARE_CHANGE_THRESHOLD = 10
RANSOMWARE_WINDOW_SECONDS = 5


def parse_filter_values(value):
    return tuple(part.strip() for part in value.replace(",", ";").split(";") if part.strip())


def is_excluded_path(path, excluded_directories, is_directory=False):
    normalized_path = os.path.normcase(os.path.abspath(path))
    for excluded in excluded_directories:
        if os.path.isabs(excluded):
            normalized_excluded = os.path.normcase(os.path.abspath(excluded))
            try:
                if os.path.commonpath((normalized_path, normalized_excluded)) == normalized_excluded:
                    return True
            except ValueError:
                continue
        elif is_directory:
            normalized_excluded = os.path.normcase(os.path.normpath(excluded))
            if os.path.basename(os.path.normpath(path)).casefold() == normalized_excluded.casefold():
                return True
            relative_suffix = os.sep + normalized_excluded.lstrip("\\/")
            if normalized_path.casefold().endswith(relative_suffix.casefold()):
                return True
    return False


def scan_directories(
    roots,
    excluded_directories,
    excluded_extensions,
    stop_event,
    include_permissions=False,
    progress_callback=None,
):
    """Return a snapshot of files and directories below the selected roots."""
    snapshot = {}
    errors = 0

    def on_walk_error(_error):
        nonlocal errors
        errors += 1

    normalized_extensions = {
        extension.casefold() if extension.startswith(".") else f".{extension.casefold()}"
        for extension in excluded_extensions
    }
    visited = 0

    for root in roots:
        if is_excluded_path(root, excluded_directories, is_directory=True):
            continue
        for current, directories, files in os.walk(
            root, topdown=True, onerror=on_walk_error, followlinks=False
        ):
            if stop_event.is_set():
                return snapshot, errors

            # Do not follow directory symlinks, but keep them in the snapshot.
            for name in list(directories):
                full_path = os.path.join(current, name)
                if is_excluded_path(full_path, excluded_directories, is_directory=True):
                    directories.remove(name)
                elif os.path.islink(full_path):
                    directories.remove(name)
                    files.append(name)

            for name in directories + files:
                visited += 1
                if progress_callback and visited % 5000 == 0:
                    progress_callback(visited)
                full_path = os.path.join(current, name)
                if is_excluded_path(
                    full_path, excluded_directories, is_directory=name in directories
                ):
                    continue
                try:
                    info = os.stat(full_path, follow_symlinks=False)
                    kind = "پوشه" if os.path.isdir(full_path) and not os.path.islink(full_path) else "فایل"
                    if kind == "فایل" and os.path.splitext(name)[1].casefold() in normalized_extensions:
                        continue
                    permissions = None
                    if include_permissions and not os.path.islink(full_path):
                        try:
                            permissions = permission_fingerprint(full_path)
                        except OSError:
                            errors += 1
                    snapshot[full_path] = (
                        kind,
                        info.st_size,
                        info.st_mtime_ns,
                        permissions,
                    )
                except OSError:
                    errors += 1

    return snapshot, errors


def sha256_file(path, stop_event=None):
    digest = hashlib.sha256()
    with open(path, "rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            if stop_event and stop_event.is_set():
                return None
            digest.update(chunk)
    return digest.hexdigest()


def permission_fingerprint(path):
    if os.name != "nt":
        mode = os.stat(path, follow_symlinks=False).st_mode
        return f"{stat.S_IMODE(mode):04o}"

    from ctypes import wintypes

    get_file_security = ctypes.WinDLL("advapi32", use_last_error=True).GetFileSecurityW
    get_file_security.argtypes = (
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    )
    get_file_security.restype = wintypes.BOOL
    security_information = 0x00000001 | 0x00000002 | 0x00000004
    required_size = wintypes.DWORD()
    get_file_security(path, security_information, None, 0, ctypes.byref(required_size))
    error = ctypes.get_last_error()
    if error != 122:
        raise ctypes.WinError(error)

    descriptor = ctypes.create_string_buffer(required_size.value)
    if not get_file_security(
        path,
        security_information,
        descriptor,
        required_size.value,
        ctypes.byref(required_size),
    ):
        raise ctypes.WinError(ctypes.get_last_error())
    return hashlib.sha256(descriptor.raw[: required_size.value]).hexdigest()


def startup_folders():
    if os.name != "nt":
        return ()
    candidates = (
        os.path.join(
            os.environ.get("APPDATA", ""),
            "Microsoft",
            "Windows",
            "Start Menu",
            "Programs",
            "Startup",
        ),
        os.path.join(
            os.environ.get("PROGRAMDATA", ""),
            "Microsoft",
            "Windows",
            "Start Menu",
            "Programs",
            "StartUp",
        ),
    )
    return tuple(path for path in candidates if os.path.isdir(path))


def scan_startup_registry():
    if os.name != "nt":
        return {}, 0

    import winreg

    locations = (
        ("HKCU", winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        ("HKCU", winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        ("HKLM", winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        ("HKLM", winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        (
            "HKCU",
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
        ),
        (
            "HKLM",
            winreg.HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
        ),
    )
    views = (
        (getattr(winreg, "KEY_WOW64_32KEY", 0), "32-bit"),
        (getattr(winreg, "KEY_WOW64_64KEY", 0), "64-bit"),
    )
    snapshot = {}
    errors = 0

    for hive_name, hive, key_path in locations:
        for view, view_name in views:
            try:
                key = winreg.OpenKey(hive, key_path, 0, winreg.KEY_READ | view)
            except FileNotFoundError:
                continue
            except OSError:
                errors += 1
                continue

            with key:
                index = 0
                while True:
                    try:
                        value_name, value, value_type = winreg.EnumValue(key, index)
                    except OSError as error:
                        if getattr(error, "winerror", None) != 259:
                            errors += 1
                        break
                    value_hash = hashlib.sha256(
                        f"{value_type}\0{value!r}".encode("utf-8", errors="replace")
                    ).hexdigest()
                    identity = (
                        f"registry://{hive_name}/{key_path}/{value_name} [{view_name}]"
                    )
                    snapshot[identity] = (value_hash, value_type)
                    index += 1

    return snapshot, errors


def is_within_path(path, root):
    try:
        normalized_path = os.path.normcase(os.path.abspath(path))
        normalized_root = os.path.normcase(os.path.abspath(root))
        return os.path.commonpath((normalized_path, normalized_root)) == normalized_root
    except ValueError:
        return False


def is_executable_path(path):
    executable_extensions = {
        ".bat", ".cmd", ".com", ".dll", ".exe", ".js", ".jse", ".lnk",
        ".msi", ".ps1", ".scr", ".vbe", ".vbs", ".wsf",
    }
    return os.path.splitext(path)[1].casefold() in executable_extensions


def describe_size(size):
    if size is None:
        return "—"
    units = ("بایت", "KB", "MB", "GB", "TB")
    value = float(size)
    for unit in units:
        if value < 1024 or unit == units[-1]:
            return f"{value:.0f} {unit}" if unit == units[0] else f"{value:.2f} {unit}"
        value /= 1024
    return f"{size} بایت"


def load_vazirmatn_font():
    font_directory = os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "assets", "fonts"
    )
    font_family = None
    for filename in ("Vazirmatn-Regular.ttf", "Vazirmatn-Bold.ttf"):
        font_path = os.path.join(font_directory, filename)
        font_id = QFontDatabase.addApplicationFont(font_path)
        if font_id < 0:
            raise RuntimeError(f"فونت برنامه بارگذاری نشد: {font_path}")
        families = QFontDatabase.applicationFontFamilies(font_id)
        if not families:
            raise RuntimeError(f"نام خانوادگی فونت پیدا نشد: {font_path}")
        if font_family is None:
            font_family = families[0]
    return font_family


def shield_check_icon():
    icon = QIcon()
    for size in (16, 32, 48, 64, 128):
        pixmap = QPixmap(size, size)
        pixmap.fill(Qt.GlobalColor.transparent)
        painter = QPainter(pixmap)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.scale(size / 64, size / 64)

        shield = QPainterPath()
        shield.moveTo(32, 4)
        shield.cubicTo(41, 9, 50, 12, 58, 14)
        shield.lineTo(56, 34)
        shield.cubicTo(55, 46, 46, 56, 32, 61)
        shield.cubicTo(18, 56, 9, 46, 8, 34)
        shield.lineTo(6, 14)
        shield.cubicTo(14, 12, 23, 9, 32, 4)
        shield.closeSubpath()

        gradient = QLinearGradient(12, 8, 50, 58)
        gradient.setColorAt(0, QColor("#29B6C5"))
        gradient.setColorAt(1, QColor("#13549A"))
        painter.setPen(QPen(QColor("#0E3D70"), 2))
        painter.setBrush(QBrush(gradient))
        painter.drawPath(shield)

        check = QPainterPath()
        check.moveTo(18, 32)
        check.lineTo(27, 41)
        check.lineTo(46, 22)
        check_pen = QPen(Qt.GlobalColor.white, 6)
        check_pen.setCapStyle(Qt.PenCapStyle.RoundCap)
        check_pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
        painter.setBrush(Qt.BrushStyle.NoBrush)
        painter.setPen(check_pen)
        painter.drawPath(check)
        painter.end()
        icon.addPixmap(pixmap)
    return icon


class DriveMonitorApp(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("ITShield Drive Monitor")
        self.resize(1100, 720)
        self.setMinimumSize(820, 560)
        self.setLayoutDirection(Qt.LayoutDirection.RightToLeft)
        self.app_icon = shield_check_icon()
        QApplication.setWindowIcon(self.app_icon)
        self.setWindowIcon(self.app_icon)
        self.settings = QSettings("DriveMonitor", "DriveMonitorApp")

        app_font = QFont(load_vazirmatn_font(), 10)
        QApplication.setFont(app_font)
        self.setFont(app_font)

        self.messages = queue.Queue(maxsize=MAX_PENDING_UI_MESSAGES)
        self.closing = False
        self.stop_event = None
        self.worker = None
        self.all_events = []
        self.visible_count = 0
        self.sort_column = None
        self.sort_reverse = False
        self.notification_box = None
        self.hash_stop_event = None
        self.hash_worker = None
        self.canary_path = self.settings.value("canary_path", "", type=str)
        self.canary_digest = self.settings.value("canary_digest", "", type=str)

        self.build_ui()
        self.message_timer = QTimer(self)
        self.message_timer.setInterval(16)
        self.message_timer.timeout.connect(self.process_messages)
        self.message_timer.start()

    def build_ui(self):
        central_widget = QWidget(self)
        self.setCentralWidget(central_widget)
        layout = QVBoxLayout(central_widget)
        layout.setContentsMargins(12, 12, 12, 10)
        layout.setSpacing(8)

        branding_row = QHBoxLayout()
        logo_label = QLabel()
        logo_label.setPixmap(self.app_icon.pixmap(44, 44))
        logo_label.setFixedSize(44, 44)
        logo_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        logo_label.setAccessibleName("لوگوی سپر و تیک ITShield")
        brand_title = QLabel("ITShield Drive Monitor")
        title_font = self.font()
        title_font.setPointSize(16)
        title_font.setWeight(QFont.Weight.DemiBold)
        brand_title.setFont(title_font)
        branding_row.addWidget(logo_label)
        branding_row.addWidget(brand_title)
        branding_row.addStretch(1)
        layout.addLayout(branding_row)

        controls = QGridLayout()
        controls.setHorizontalSpacing(8)
        controls.setVerticalSpacing(7)
        layout.addLayout(controls)

        controls.addWidget(
            QLabel("مسیر پایش (انتخاب کل درایو ممکن است زمان‌بر باشد):"), 0, 0
        )
        self.path_entry = QLineEdit()
        self.path_entry.setPlaceholderText(
            "مسیر پوشه را وارد کنید یا «افزودن پوشه» را بزنید"
        )
        self.path_entry.setAlignment(Qt.AlignmentFlag.AlignRight)
        controls.addWidget(self.path_entry, 0, 1)
        self.browse_button = QPushButton("افزودن پوشه…")
        self.browse_button.clicked.connect(self.browse)
        controls.addWidget(self.browse_button, 0, 2)

        self.roots_list = QListWidget()
        self.roots_list.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.roots_list.setMaximumHeight(78)
        controls.addWidget(self.roots_list, 1, 0, 1, 2)
        self.remove_root_button = QPushButton("حذف مسیر انتخابی")
        self.remove_root_button.clicked.connect(self.remove_roots)
        controls.addWidget(self.remove_root_button, 1, 2)

        controls.addWidget(QLabel("پوشه‌های حساس:"), 2, 0)
        self.sensitive_paths_list = QListWidget()
        self.sensitive_paths_list.setMaximumHeight(58)
        stored_sensitive_paths = self.settings.value("sensitive_paths", [])
        if isinstance(stored_sensitive_paths, str):
            stored_sensitive_paths = [stored_sensitive_paths]
        self.sensitive_paths_list.addItems(stored_sensitive_paths)
        controls.addWidget(self.sensitive_paths_list, 2, 1)
        sensitive_buttons = QVBoxLayout()
        self.add_sensitive_button = QPushButton("افزودن…")
        self.add_sensitive_button.clicked.connect(self.add_sensitive_folder)
        sensitive_buttons.addWidget(self.add_sensitive_button)
        self.remove_sensitive_button = QPushButton("حذف انتخابی")
        self.remove_sensitive_button.clicked.connect(self.remove_sensitive_folders)
        sensitive_buttons.addWidget(self.remove_sensitive_button)
        controls.addLayout(sensitive_buttons, 2, 2)

        controls.addWidget(QLabel("نادیده‌گرفتن پوشه‌ها (نام/مسیر؛ با ; جدا):"), 3, 0)
        self.excluded_directories_entry = QLineEdit()
        self.excluded_directories_entry.setAlignment(Qt.AlignmentFlag.AlignRight)
        controls.addWidget(self.excluded_directories_entry, 3, 1, 1, 2)

        controls.addWidget(QLabel("نادیده‌گرفتن پسوندها (مثل .tmp؛ با ; جدا):"), 4, 0)
        self.excluded_extensions_entry = QLineEdit()
        self.excluded_extensions_entry.setAlignment(Qt.AlignmentFlag.AlignRight)
        controls.addWidget(self.excluded_extensions_entry, 4, 1, 1, 2)

        controls.addWidget(QLabel("فاصله بررسی (ثانیه):"), 5, 0)
        self.interval_entry = QLineEdit("5")
        self.interval_entry.setMaximumWidth(110)
        self.interval_entry.setAlignment(Qt.AlignmentFlag.AlignRight)
        controls.addWidget(self.interval_entry, 5, 1)
        controls.setColumnStretch(1, 1)

        security_options = QHBoxLayout()
        layout.addLayout(security_options)
        self.ransomware_checkbox = QCheckBox(
            f"ضدباج‌افزار: {RANSOMWARE_CHANGE_THRESHOLD} تغییر در "
            f"{RANSOMWARE_WINDOW_SECONDS} ثانیه"
        )
        self.ransomware_checkbox.setChecked(True)
        self.ransomware_checkbox.setToolTip(
            "هشدار بر اساس تغییرات کشف‌شده در اسکن‌هاست و جلوی رمزگذاری را نمی‌گیرد. "
            "فاصله بررسی را حداکثر ۵ ثانیه قرار دهید."
        )
        security_options.addWidget(self.ransomware_checkbox)
        self.startup_checkbox = QCheckBox("پایش فایل‌های اجرایی و راه‌اندازی ویندوز")
        self.startup_checkbox.setChecked(os.name == "nt")
        self.startup_checkbox.setEnabled(os.name == "nt")
        self.startup_checkbox.setToolTip(
            "پوشه‌های Startup و ورودی‌های Run/RunOnce رجیستری ویندوز پایش می‌شوند."
        )
        security_options.addWidget(self.startup_checkbox)
        self.permissions_checkbox = QCheckBox("پایش تغییر مجوزها (ممکن است کند شود)")
        self.permissions_checkbox.setToolTip(
            "تغییر ACL ویندوز یا بیت‌های مجوز سیستم‌عامل را با اثر انگشت مقایسه می‌کند."
        )
        security_options.addWidget(self.permissions_checkbox)
        security_options.addStretch(1)

        actions = QHBoxLayout()
        layout.addLayout(actions)
        self.start_button = QPushButton("شروع پایش")
        self.start_button.clicked.connect(self.start)
        actions.addWidget(self.start_button)
        self.stop_button = QPushButton("توقف")
        self.stop_button.setEnabled(False)
        self.stop_button.clicked.connect(self.stop)
        actions.addWidget(self.stop_button)
        self.export_button = QPushButton("ذخیره گزارش CSV…")
        self.export_button.clicked.connect(self.export_csv)
        actions.addWidget(self.export_button)
        self.load_button = QPushButton("بارگذاری گزارش…")
        self.load_button.clicked.connect(self.load_csv)
        actions.addWidget(self.load_button)
        self.hash_button = QPushButton("هش‌گیری فایل/پوشه…")
        hash_menu = QMenu(self.hash_button)
        hash_file_action = hash_menu.addAction("انتخاب فایل…")
        hash_file_action.triggered.connect(self.select_hash_file)
        hash_folder_action = hash_menu.addAction("انتخاب پوشه و محتویات…")
        hash_folder_action.triggered.connect(self.select_hash_folder)
        self.hash_button.setMenu(hash_menu)
        actions.addWidget(self.hash_button)
        self.cancel_hash_button = QPushButton("لغو هش‌گیری")
        self.cancel_hash_button.setEnabled(False)
        self.cancel_hash_button.clicked.connect(self.cancel_hashing)
        actions.addWidget(self.cancel_hash_button)
        self.canary_button = QPushButton("انتخاب پوشه و ساخت فایل طعمه…")
        self.canary_button.setMinimumWidth(250)
        self.canary_button.clicked.connect(self.configure_canary)
        actions.addStretch(1)

        canary_group = QGroupBox("تنظیم فایل طعمه (Canary)")
        canary_row = QHBoxLayout(canary_group)
        self.canary_status_label = QLabel()
        self.canary_status_label.setAlignment(
            Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter
        )
        self.canary_status_label.setWordWrap(True)
        canary_row.addWidget(self.canary_button)
        canary_row.addWidget(self.canary_status_label, 1)
        layout.addWidget(canary_group)
        self.update_canary_label()

        search_row = QHBoxLayout()
        layout.addLayout(search_row)
        self.notify_checkbox = QCheckBox("اعلان داخل برنامه")
        self.notify_checkbox.setChecked(True)
        search_row.addWidget(self.notify_checkbox)
        search_row.addStretch(1)
        search_row.addWidget(QLabel("جستجو:"))
        self.search_entry = QLineEdit()
        self.search_entry.setAlignment(Qt.AlignmentFlag.AlignRight)
        self.search_entry.textChanged.connect(self.refresh_table)
        search_row.addWidget(self.search_entry, 1)

        self.status_label = QLabel(
            "آماده — ابتدا پوشه‌های موردنظر را اضافه کنید؛ پایش کل درایو ممکن است زمان‌بر باشد."
        )
        self.status_label.setAlignment(Qt.AlignmentFlag.AlignRight)
        layout.addWidget(self.status_label)

        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(
            ("SHA-256", "جزئیات", "مسیر", "نوع تغییر", "زمان")
        )
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setAlternatingRowColors(True)
        self.table.verticalHeader().setVisible(False)
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
        header.resizeSection(0, 470)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.Interactive)
        header.resizeSection(1, 240)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        header.sectionClicked.connect(self.sort_by_section)
        layout.addWidget(self.table, 1)

        footer = QLabel(
            "برای روان ماندن برنامه، فقط پوشه‌های لازم را انتخاب کنید. "
            "هش‌گیری بازگشتی از «هش‌گیری فایل/پوشه» در دسترس است؛ "
            "هشدارها مانع اجرای بدافزار نمی‌شوند."
        )
        footer.setAlignment(Qt.AlignmentFlag.AlignRight)
        layout.addWidget(footer)

    def browse(self):
        selected = QFileDialog.getExistingDirectory(
            self, "انتخاب پوشه برای پایش", self.path_entry.text()
        )
        if selected:
            self.path_entry.setText(selected)
            self.add_root(selected)

    def add_root(self, path):
        normalized = os.path.normcase(os.path.abspath(path))
        existing = {
            os.path.normcase(os.path.abspath(self.roots_list.item(index).text()))
            for index in range(self.roots_list.count())
        }
        if normalized not in existing:
            self.roots_list.addItem(os.path.abspath(path))

    def remove_roots(self):
        for item in self.roots_list.selectedItems():
            self.roots_list.takeItem(self.roots_list.row(item))

    def add_sensitive_folder(self):
        folder = QFileDialog.getExistingDirectory(self, "انتخاب پوشه حساس")
        if not folder:
            return
        existing = {
            os.path.normcase(os.path.abspath(self.sensitive_paths_list.item(index).text()))
            for index in range(self.sensitive_paths_list.count())
        }
        normalized = os.path.normcase(os.path.abspath(folder))
        if normalized not in existing:
            self.sensitive_paths_list.addItem(os.path.abspath(folder))
            self.save_sensitive_paths()

    def remove_sensitive_folders(self):
        for item in self.sensitive_paths_list.selectedItems():
            self.sensitive_paths_list.takeItem(self.sensitive_paths_list.row(item))
        self.save_sensitive_paths()

    def save_sensitive_paths(self):
        paths = [
            self.sensitive_paths_list.item(index).text()
            for index in range(self.sensitive_paths_list.count())
        ]
        self.settings.setValue("sensitive_paths", paths)
        self.settings.sync()
        if self.settings.status() != QSettings.Status.NoError:
            QMessageBox.critical(
                self, "خطا در ذخیره تنظیمات", "پوشه‌های حساس در تنظیمات ذخیره نشدند."
            )

    def configure_canary(self):
        if self.canary_path:
            answer = QMessageBox.question(
                self,
                "جایگزینی فایل طعمه",
                "یک فایل طعمه تنظیم شده است. فایل قبلی حذف نخواهد شد و دیگر پایش نمی‌شود. ادامه می‌دهید؟",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if answer != QMessageBox.StandardButton.Yes:
                return

        folder = QFileDialog.getExistingDirectory(self, "انتخاب محل فایل طعمه")
        if not folder:
            return
        canary_directory = os.path.join(folder, ".drive_monitor_canary")
        try:
            if os.path.islink(canary_directory):
                raise OSError("مسیر پوشه طعمه یک پیوند نمادین است.")
            os.makedirs(canary_directory, exist_ok=True)
            if not os.path.isdir(canary_directory):
                raise OSError("مسیر پوشه طعمه یک پوشه معتبر نیست.")
            canary_path = os.path.join(
                canary_directory, f"sentinel_{uuid.uuid4().hex}.txt"
            )
            with open(canary_path, "x", encoding="utf-8") as canary_file:
                canary_file.write(
                    "Drive Monitor harmless canary file.\n"
                    f"Random identifier: {uuid.uuid4().hex}\n"
                )
            digest = sha256_file(canary_path)
        except OSError as error:
            QMessageBox.critical(self, "خطا در ساخت فایل طعمه", str(error))
            return

        self.canary_path = canary_path
        self.canary_digest = digest
        self.settings.setValue("canary_path", canary_path)
        self.settings.setValue("canary_digest", digest)
        self.settings.sync()
        if self.settings.status() != QSettings.Status.NoError:
            QMessageBox.critical(
                self,
                "خطا در ذخیره تنظیمات",
                "فایل طعمه ساخته شد، اما مسیر آن ذخیره نشد؛ برنامه ممکن است پس از بسته‌شدن آن را پایش نکند.",
            )
        self.update_canary_label()
        QMessageBox.information(
            self,
            "فایل طعمه آماده است",
            "فایل بی‌خطر ساخته شد. دست‌کاری یا حذف آن هنگام پایش هشدار امنیتی ایجاد می‌کند.",
        )

    def update_canary_label(self):
        if self.canary_path:
            self.canary_status_label.setText(f"فایل طعمهٔ فعال: {self.canary_path}")
        else:
            self.canary_status_label.setText(
                "هنوز ساخته نشده؛ پوشهٔ محل نگهداری را با دکمه انتخاب کنید."
            )

    def select_hash_file(self):
        filename, _selected_filter = QFileDialog.getOpenFileName(
            self, "انتخاب فایل برای محاسبه هش", "", "همه فایل‌ها (*)"
        )
        if filename:
            self.start_hashing(filename)

    def select_hash_folder(self):
        folder = QFileDialog.getExistingDirectory(self, "انتخاب پوشه برای هش‌گیری")
        if folder:
            self.start_hashing(folder)

    def start_hashing(self, target):
        if not (os.path.isfile(target) or os.path.isdir(target)):
            QMessageBox.critical(self, "مسیر نامعتبر", "فایل یا پوشه انتخاب‌شده در دسترس نیست.")
            return
        if os.path.islink(target):
            QMessageBox.critical(
                self, "مسیر نامعتبر", "برای جلوگیری از خروج از مسیر انتخابی، پیوند نمادین هش نمی‌شود."
            )
            return

        self.hash_stop_event = threading.Event()
        self.hash_button.setEnabled(False)
        self.cancel_hash_button.setEnabled(True)
        self.status_label.setText("هش‌گیری شروع شد؛ برای پوشه‌های بزرگ ممکن است زمان‌بر باشد…")
        self.hash_worker = threading.Thread(
            target=self.calculate_target_hashes,
            args=(target, self.hash_stop_event),
            daemon=True,
        )
        self.hash_worker.start()

    def calculate_target_hashes(self, target, stop_event):
        count = 0
        errors = 0
        batch = []
        last_progress = time.monotonic()

        def on_walk_error(error):
            nonlocal errors
            errors += 1
            self.post_message("hash_walk_error", str(error))

        if os.path.isfile(target):
            files = (target,)
        else:
            def walk_files():
                for current, directories, filenames in os.walk(
                    target, topdown=True, onerror=on_walk_error, followlinks=False
                ):
                    if stop_event.is_set():
                        break
                    directories[:] = [
                        name
                        for name in directories
                        if not os.path.islink(os.path.join(current, name))
                    ]
                    for name in filenames:
                        path = os.path.join(current, name)
                        if not os.path.islink(path):
                            yield path

            files = walk_files()

        try:
            for path in files:
                if stop_event.is_set():
                    break
                try:
                    digest = sha256_file(path, stop_event)
                    if stop_event.is_set():
                        break
                    details = f"اندازه: {describe_size(os.path.getsize(path))}"
                except OSError as error:
                    digest = ""
                    details = f"خطا در خواندن فایل: {error}"
                    errors += 1
                batch.append(("محاسبه هش", path, details, digest))
                count += 1
                now = time.monotonic()
                if now - last_progress >= 0.25:
                    last_progress = now
                    self.post_message(
                        "hash_progress", (count, os.path.basename(path))
                    )
                if len(batch) >= EVENTS_PER_UI_BATCH:
                    self.post_message("hash_batch", batch)
                    batch = []
            if batch:
                self.post_message("hash_batch", batch)
        except Exception as error:
            errors += 1
            self.post_message("hash_error", str(error))
        finally:
            self.post_message(
                "hash_finished", (count, errors, stop_event.is_set())
            )

    def cancel_hashing(self):
        if self.hash_stop_event:
            self.hash_stop_event.set()
            self.status_label.setText("در حال لغو هش‌گیری…")

    def post_message(self, kind, payload=None):
        while not self.closing:
            try:
                self.messages.put((kind, payload), timeout=0.1)
                return True
            except queue.Full:
                continue
        return False

    def post_event_batches(self, events):
        for start in range(0, len(events), EVENTS_PER_UI_BATCH):
            if not self.post_message(
                "event_batch", events[start : start + EVENTS_PER_UI_BATCH]
            ):
                return

    @staticmethod
    def canary_tamper_reason(path, expected_digest):
        if not path:
            return None
        if os.path.islink(path):
            return "فایل طعمه به پیوند نمادین تبدیل شده است."
        if not os.path.isfile(path):
            return "فایل طعمه حذف شده یا در دسترس نیست."
        if not expected_digest:
            return "اثر انگشت امن فایل طعمه ذخیره نشده است."
        try:
            if sha256_file(path) != expected_digest:
                return "محتوای فایل طعمه تغییر کرده است."
        except OSError as error:
            return f"خواندن فایل طعمه ناموفق بود: {error}"
        return None

    @staticmethod
    def path_security_reasons(path, sensitive_paths, startup_paths=()):
        if path.startswith("registry://"):
            return ["تغییر ورودی راه‌اندازی ویندوز"]
        reasons = []
        if any(is_within_path(path, root) for root in sensitive_paths):
            reasons.append("مسیر حساس")
        if any(is_within_path(path, root) for root in startup_paths):
            reasons.append("مسیر راه‌اندازی ویندوز")
        if is_executable_path(path):
            reasons.append("فایل اجرایی/اسکریپت")
        return reasons

    @staticmethod
    def registry_events(previous, current):
        events = []
        for path in current.keys() - previous.keys():
            digest, value_type = current[path]
            name = path.rsplit("/", 1)[-1].split(" [", 1)[0]
            events.append(
                (
                    "ایجاد",
                    path,
                    f"ورودی Startup جدید؛ نام: {name}؛ نوع داده: {value_type}",
                    digest,
                )
            )
        for path in previous.keys() - current.keys():
            digest, value_type = previous[path]
            name = path.rsplit("/", 1)[-1].split(" [", 1)[0]
            events.append(
                (
                    "حذف",
                    path,
                    f"ورودی Startup حذف شد؛ نام: {name}؛ نوع قبلی: {value_type}",
                    digest,
                )
            )
        for path in current.keys() & previous.keys():
            old_digest, old_type = previous[path]
            digest, value_type = current[path]
            if old_digest != digest or old_type != value_type:
                name = path.rsplit("/", 1)[-1].split(" [", 1)[0]
                events.append(
                    (
                        "ویرایش",
                        path,
                        f"ورودی Startup ویرایش شد؛ نام: {name}؛ نوع داده: {value_type}",
                        digest,
                    )
                )
        return events

    def start(self):
        path_text = self.path_entry.text().strip()
        if path_text:
            self.add_root(os.path.abspath(os.path.expanduser(path_text)))
        roots = [
            os.path.abspath(os.path.expanduser(self.roots_list.item(index).text()))
            for index in range(self.roots_list.count())
        ]
        if not roots:
            QMessageBox.critical(
                self, "مسیر نامعتبر", "ابتدا یک یا چند پوشه برای پایش انتخاب کنید."
            )
            return
        watch_startup = self.startup_checkbox.isChecked() and os.name == "nt"
        startup_paths = startup_folders() if watch_startup else ()
        for path in startup_paths:
            if not any(is_within_path(path, root) for root in roots):
                roots.append(path)
        invalid_roots = [root for root in roots if not os.path.isdir(root)]
        if not roots or invalid_roots:
            message = (
                "حداقل یک پوشه معتبر انتخاب کنید."
                if not roots
                else f"این مسیرها وجود ندارند یا قابل دسترسی نیستند:\n{os.linesep.join(invalid_roots)}"
            )
            QMessageBox.critical(self, "مسیر نامعتبر", message)
            return
        def is_volume_root(path):
            absolute_path = os.path.abspath(path)
            drive, tail = os.path.splitdrive(absolute_path)
            return (
                bool(drive) and tail in (os.sep, os.altsep)
            ) or absolute_path == os.path.abspath(os.sep)

        if any(is_volume_root(root) for root in roots):
            answer = QMessageBox.warning(
                self,
                "پایش کل درایو",
                "پایش کل درایو ممکن است زمان‌بر باشد و حافظه زیادی مصرف کند. "
                "برای روان‌تر بودن برنامه، یک یا چند پوشه مشخص را انتخاب کنید. "
                "با این حال ادامه می‌دهید؟",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if answer != QMessageBox.StandardButton.Yes:
                return
        try:
            interval = float(self.interval_entry.text())
            if not 1 <= interval <= 3600:
                raise ValueError
        except ValueError:
            QMessageBox.critical(
                self, "فاصله نامعتبر", "فاصله بررسی باید عددی بین 1 تا 3600 باشد."
            )
            return
        if self.ransomware_checkbox.isChecked() and interval > RANSOMWARE_WINDOW_SECONDS:
            QMessageBox.warning(
                self,
                "فاصله بررسی زیاد است",
                f"آستانه ضدباج‌افزار {RANSOMWARE_CHANGE_THRESHOLD} تغییر در "
                f"{RANSOMWARE_WINDOW_SECONDS} ثانیه است؛ فاصله بررسی را به "
                f"{RANSOMWARE_WINDOW_SECONDS} ثانیه یا کمتر کاهش دهید.",
            )
            return

        self.path_entry.setText(roots[0])
        excluded_directories = parse_filter_values(self.excluded_directories_entry.text())
        excluded_extensions = parse_filter_values(self.excluded_extensions_entry.text())
        sensitive_paths = tuple(
            self.sensitive_paths_list.item(index).text()
            for index in range(self.sensitive_paths_list.count())
        )
        self.save_sensitive_paths()
        self.stop_event = threading.Event()
        self.set_monitor_controls_enabled(False)
        self.start_button.setEnabled(False)
        self.stop_button.setEnabled(True)
        self.status_label.setText("در حال اسکن اولیه؛ پوشه‌های بزرگ ممکن است زمان‌بر باشند…")
        self.worker = threading.Thread(
            target=self.monitor,
            args=(
                roots,
                interval,
                excluded_directories,
                excluded_extensions,
                self.stop_event,
                sensitive_paths,
                self.permissions_checkbox.isChecked(),
                watch_startup,
                self.ransomware_checkbox.isChecked(),
                self.canary_path,
                self.canary_digest,
            ),
            daemon=True,
        )
        self.worker.start()

    def set_monitor_controls_enabled(self, enabled):
        for widget in (
            self.path_entry,
            self.browse_button,
            self.roots_list,
            self.remove_root_button,
            self.sensitive_paths_list,
            self.add_sensitive_button,
            self.remove_sensitive_button,
            self.excluded_directories_entry,
            self.excluded_extensions_entry,
            self.interval_entry,
            self.ransomware_checkbox,
            self.permissions_checkbox,
            self.canary_button,
        ):
            widget.setEnabled(enabled)
        self.startup_checkbox.setEnabled(enabled and os.name == "nt")
        self.start_button.setEnabled(enabled)
        self.stop_button.setEnabled(not enabled)

    def monitor(
        self,
        roots,
        interval,
        excluded_directories,
        excluded_extensions,
        stop_event,
        sensitive_paths,
        include_permissions,
        watch_startup,
        detect_ransomware_burst,
        canary_path,
        canary_digest,
    ):
        def report_progress(visited):
            self.post_message("scan_progress", visited)

        scan_exclusions = list(excluded_directories)
        if canary_path:
            scan_exclusions.append(os.path.dirname(canary_path))
        startup_paths = startup_folders() if watch_startup else ()
        monitored_sensitive_paths = tuple(sensitive_paths)
        recent_changes = deque(maxlen=RANSOMWARE_CHANGE_THRESHOLD)
        ransomware_alerted = False
        canary_alerted = False
        try:
            previous, errors = scan_directories(
                roots,
                scan_exclusions,
                excluded_extensions,
                stop_event,
                include_permissions,
                report_progress,
            )
            if stop_event.is_set():
                return
            registry_previous = {}
            registry_errors = 0
            if watch_startup:
                registry_previous, registry_errors = scan_startup_registry()
            self.post_message("baseline", (len(previous), errors + registry_errors))
            canary_reason = self.canary_tamper_reason(canary_path, canary_digest)
            if canary_reason:
                self.post_message("canary_alert", (canary_reason, canary_path))
                canary_alerted = True

            while not stop_event.wait(interval):
                self.post_message("status", "در حال بررسی تغییرات…")
                scan_started = time.monotonic()
                current, errors = scan_directories(
                    roots,
                    scan_exclusions,
                    excluded_extensions,
                    stop_event,
                    include_permissions,
                    report_progress,
                )
                if stop_event.is_set():
                    break
                scan_duration = time.monotonic() - scan_started

                events = []
                security_reasons = []
                for path in current:
                    if stop_event.is_set():
                        break
                    if path in previous:
                        continue
                    kind, size, _mtime, _permissions = current[path]
                    details = f"{kind}؛ اندازه: {describe_size(size)}"
                    digest = ""
                    if kind == "فایل" and not os.path.islink(path):
                        digest, hash_error = self.hash_file_result(path, stop_event)
                        if hash_error:
                            details = f"{details}؛ خطا در محاسبه هش: {hash_error}"
                    elif kind == "فایل":
                        details = f"{details}؛ پیوند نمادین است و محتوای مقصد هش نشد"
                    reasons = self.path_security_reasons(
                        path, monitored_sensitive_paths, startup_paths
                    )
                    if reasons:
                        details = f"{details}؛ هشدار امنیتی: {', '.join(reasons)}"
                        security_reasons.append((path, reasons))
                    events.append(("ایجاد", path, details, digest))
                if stop_event.is_set():
                    break
                for path in previous:
                    if stop_event.is_set():
                        break
                    if path in current:
                        continue
                    kind, size, _mtime, _permissions = previous[path]
                    reasons = self.path_security_reasons(
                        path, monitored_sensitive_paths, startup_paths
                    )
                    details = f"{kind}؛ اندازه قبلی: {describe_size(size)}"
                    if reasons:
                        details = f"{details}؛ هشدار امنیتی: {', '.join(reasons)}"
                        security_reasons.append((path, reasons))
                    events.append(
                        ("حذف", path, details, "")
                    )
                if stop_event.is_set():
                    break
                for path, current_state in current.items():
                    if stop_event.is_set():
                        break
                    old_state = previous.get(path)
                    if old_state is None:
                        continue
                    old_kind, old_size, old_mtime, old_permissions = old_state
                    kind, size, mtime, permissions = current_state
                    if (
                        kind == "فایل"
                        and not os.path.islink(path)
                        and (size != old_size or mtime != old_mtime)
                    ):
                        details = f"اندازه: {describe_size(old_size)} ← {describe_size(size)}"
                        digest, hash_error = self.hash_file_result(path, stop_event)
                        if hash_error:
                            details = f"{details}؛ خطا در محاسبه هش: {hash_error}"
                        reasons = self.path_security_reasons(
                            path, monitored_sensitive_paths, startup_paths
                        )
                        if reasons:
                            details = f"{details}؛ هشدار امنیتی: {', '.join(reasons)}"
                            security_reasons.append((path, reasons))
                        events.append(("ویرایش", path, details, digest))
                    if (
                        include_permissions
                        and old_permissions is not None
                        and permissions is not None
                        and old_permissions != permissions
                    ):
                        reasons = ["تغییر مجوز دسترسی"]
                        details = (
                            f"اثر انگشت مجوز قبلی: {old_permissions}؛ "
                            f"اثر انگشت جدید: {permissions}"
                        )
                        if self.path_security_reasons(
                            path, monitored_sensitive_paths, startup_paths
                        ):
                            reasons.append("مسیر حساس")
                        security_reasons.append((path, reasons))
                        events.append(("تغییر مجوز", path, details, ""))
                if stop_event.is_set():
                    break

                registry_errors = 0
                if watch_startup:
                    registry_current, registry_errors = scan_startup_registry()
                    events.extend(
                        self.registry_events(registry_previous, registry_current)
                    )
                    for registry_event in events:
                        if registry_event[1].startswith("registry://"):
                            security_reasons.append(
                                (registry_event[1], ["تغییر ورودی Startup رجیستری"])
                            )
                    registry_previous = registry_current

                event_time = time.monotonic()
                file_event_count = 0
                last_file_event_path = None
                for event in events:
                    if not event[1].startswith("registry://"):
                        file_event_count += 1
                        last_file_event_path = event[1]
                if detect_ransomware_burst and scan_duration <= RANSOMWARE_WINDOW_SECONDS:
                    recent_changes.extend(
                        [event_time]
                        * min(file_event_count, RANSOMWARE_CHANGE_THRESHOLD)
                    )
                    while (
                        recent_changes
                        and event_time - recent_changes[0] > RANSOMWARE_WINDOW_SECONDS
                    ):
                        recent_changes.popleft()
                    if (
                        file_event_count
                        and last_file_event_path
                        and len(recent_changes) >= RANSOMWARE_CHANGE_THRESHOLD
                        and not ransomware_alerted
                    ):
                        security_reasons.append(
                            (
                                last_file_event_path,
                                ["جهش غیرعادی تغییرات؛ احتمال فعالیت باج‌افزار"],
                            )
                        )
                        ransomware_alerted = True
                    elif len(recent_changes) < RANSOMWARE_CHANGE_THRESHOLD:
                        ransomware_alerted = False
                else:
                    recent_changes.clear()
                    ransomware_alerted = False

                if canary_path and not canary_alerted:
                    canary_reason = self.canary_tamper_reason(canary_path, canary_digest)
                    if canary_reason:
                        self.post_message("canary_alert", (canary_reason, canary_path))
                        canary_alerted = True

                self.post_event_batches(events)
                if security_reasons:
                    self.post_message("security_alert", security_reasons)
                previous = current
                self.post_message(
                    "scan_done",
                    (len(current), errors + registry_errors, len(events), scan_duration),
                )

        except Exception as error:
            self.post_message("error", str(error))
        finally:
            self.post_message("finished")

    @staticmethod
    def hash_file_result(path, stop_event=None):
        try:
            digest = sha256_file(path, stop_event)
            return (digest or ""), None
        except OSError as error:
            return "", str(error)

    def process_messages(self):
        for _ in range(MAX_MESSAGES_PER_UI_TICK):
            try:
                kind, payload = self.messages.get_nowait()
            except queue.Empty:
                break

            if kind == "baseline":
                count, errors = payload
                suffix = f"؛ {errors} مورد غیرقابل‌خواندن" if errors else ""
                self.status_label.setText(f"پایش فعال — {count:,} مورد در اسکن اولیه{suffix}")
            elif kind == "status":
                self.status_label.setText(payload)
            elif kind == "scan_progress":
                self.status_label.setText(f"در حال اسکن — {payload:,} مورد بررسی شد…")
            elif kind in ("event_batch", "hash_batch"):
                self.add_events(payload)
            elif kind == "hash_progress":
                count, filename = payload
                self.status_label.setText(
                    f"در حال هش‌گیری — {count:,} فایل؛ {filename}"
                )
            elif kind == "hash_walk_error":
                self.status_label.setText(f"خطا در خواندن پوشه: {payload}")
            elif kind == "hash_error":
                QMessageBox.critical(self, "خطا در هش‌گیری", payload)
            elif kind == "hash_finished":
                count, errors, cancelled = payload
                self.hash_button.setEnabled(True)
                self.cancel_hash_button.setEnabled(False)
                if cancelled:
                    self.status_label.setText(
                        f"هش‌گیری لغو شد؛ {count:,} فایل بررسی و {errors:,} خطا ثبت شد."
                    )
                else:
                    summary = (
                        "هیچ فایلی در مسیر انتخاب‌شده پیدا نشد."
                        if count == 0
                        else f"هش‌گیری تمام شد؛ {count:,} فایل بررسی و {errors:,} خطا ثبت شد."
                    )
                    self.status_label.setText(summary)
            elif kind == "security_alert":
                self.show_security_alert(payload)
            elif kind == "canary_alert":
                reason, path = payload
                self.add_event(("هشدار فایل طعمه", path, reason, ""))
                self.show_security_alert([(path, [reason])], critical=True)
            elif kind == "scan_done":
                count, errors, changes, scan_duration = payload
                suffix = f"؛ {errors} مورد غیرقابل‌خواندن" if errors else ""
                if (
                    self.ransomware_checkbox.isChecked()
                    and scan_duration > RANSOMWARE_WINDOW_SECONDS
                ):
                    suffix += "؛ این دور طولانی بود و هشدار ضدباج‌افزار ممکن است دقیق نباشد"
                self.status_label.setText(
                    f"پایش فعال — {changes:,} تغییر در این دور؛ {count:,} مورد بررسی شد{suffix}"
                )
                if changes and self.notify_checkbox.isChecked():
                    self.show_notification(changes)
            elif kind == "error":
                QMessageBox.critical(self, "خطا در پایش", payload)
                self.status_label.setText("پایش با خطا متوقف شد.")
            elif kind == "finished":
                self.set_monitor_controls_enabled(True)
                if self.status_label.text().startswith("در حال"):
                    self.status_label.setText("پایش متوقف شد.")

    def add_event(self, event):
        self.add_events([event])

    def add_events(self, events):
        if not events:
            return
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        records = [(timestamp, *event) for event in events]
        self.all_events.extend(records)
        if self.sort_column:
            self.refresh_table()
            return
        self.table.setUpdatesEnabled(False)
        for record in records:
            if self.matches_search(record):
                self.insert_table_record(record)
        overflow = self.table.rowCount() - MAX_VISIBLE_EVENTS
        for _ in range(max(0, overflow)):
            self.table.removeRow(0)
        self.table.setUpdatesEnabled(True)
        self.table.viewport().update()
        self.visible_count = self.table.rowCount()
        self.table.scrollToBottom()

    def insert_table_record(self, record):
        timestamp, change, path, details, digest = record
        row = self.table.rowCount()
        self.table.insertRow(row)
        values = (digest, details, path, change, timestamp)
        for column, value in enumerate(values):
            item = QTableWidgetItem(value)
            alignment = Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter
            if column == 0:
                item.setFont(QFont("Consolas", 9))
                item.setTextAlignment(
                    int(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
                )
                item.setToolTip(value)
            else:
                item.setTextAlignment(int(alignment))
            self.table.setItem(row, column, item)

    def matches_search(self, record):
        query = self.search_entry.text().strip().casefold()
        return not query or query in " ".join(record).casefold()

    def refresh_table(self, *_args):
        records = [record for record in self.all_events if self.matches_search(record)]
        if len(records) > MAX_VISIBLE_EVENTS:
            records = records[-MAX_VISIBLE_EVENTS:]
        if self.sort_column:
            column_index = {"time": 0, "change": 1, "path": 2, "details": 3, "hash": 4}[
                self.sort_column
            ]
            records.sort(
                key=lambda record: record[column_index].casefold(),
                reverse=self.sort_reverse,
            )
        self.table.setUpdatesEnabled(False)
        self.table.setRowCount(0)
        for record in records:
            self.insert_table_record(record)
        self.table.setUpdatesEnabled(True)
        self.table.viewport().update()
        self.visible_count = len(records)

    def sort_by_section(self, section):
        columns = ("hash", "details", "path", "change", "time")
        self.sort_by(columns[section])

    def sort_by(self, column):
        if self.sort_column == column:
            self.sort_reverse = not self.sort_reverse
        else:
            self.sort_column = column
            self.sort_reverse = False
        self.refresh_table()

    def show_notification(self, changes):
        if self.notification_box:
            self.notification_box.close()
        popup = QMessageBox(self)
        self.notification_box = popup
        popup.setWindowTitle("تغییر در فایل‌ها")
        popup.setText(f"{changes:,} تغییر جدید شناسایی شد.")
        popup.setStandardButtons(QMessageBox.StandardButton.Close)
        popup.button(QMessageBox.StandardButton.Close).setText("بستن")
        popup.setWindowModality(Qt.WindowModality.NonModal)
        popup.show()
        QTimer.singleShot(5000, popup.accept)

    def show_security_alert(self, alerts, critical=False):
        unique_alerts = []
        seen = set()
        for path, reasons in alerts:
            for reason in reasons:
                item = (path, reason)
                if item not in seen:
                    seen.add(item)
                    unique_alerts.append(item)

        lines = [
            f"{path}\n  {reason}"
            for path, reason in unique_alerts[:8]
        ]
        if len(unique_alerts) > 8:
            lines.append(f"و {len(unique_alerts) - 8} هشدار دیگر…")

        box = QMessageBox(self)
        box.setWindowTitle("هشدار امنیتی")
        box.setIcon(
            QMessageBox.Icon.Critical if critical else QMessageBox.Icon.Warning
        )
        box.setText("\n\n".join(lines))
        stop_button = box.addButton(
            "توقف پایش", QMessageBox.ButtonRole.DestructiveRole
        )
        open_button = box.addButton(
            "بازکردن محل", QMessageBox.ButtonRole.ActionRole
        )
        continue_button = box.addButton(
            "ادامه پایش", QMessageBox.ButtonRole.AcceptRole
        )
        box.setDefaultButton(continue_button)

        self.message_timer.stop()
        try:
            box.exec()
        finally:
            self.message_timer.start()

        if box.clickedButton() == stop_button:
            self.stop()
        elif box.clickedButton() == open_button and unique_alerts:
            path = unique_alerts[0][0]
            if path.startswith("registry://"):
                opened = os.name == "nt" and QProcess.startDetached("regedit.exe", [])
            else:
                target = path if os.path.isdir(path) else os.path.dirname(path)
                opened = bool(target) and QDesktopServices.openUrl(QUrl.fromLocalFile(target))
            if not opened:
                QMessageBox.warning(
                    self, "بازکردن محل ناموفق بود", "امکان بازکردن مسیر هشدار وجود ندارد."
                )

    def stop(self):
        if self.stop_event:
            self.stop_event.set()
            self.status_label.setText("در حال توقف؛ پس از پایان اسکن فعلی متوقف می‌شود…")

    def export_csv(self):
        if not self.all_events:
            QMessageBox.information(self, "گزارش", "هنوز تغییری برای ذخیره ثبت نشده است.")
            return
        filename, _selected_filter = QFileDialog.getSaveFileName(
            self,
            "ذخیره گزارش",
            "drive_changes.csv",
            "CSV (*.csv);;همه فایل‌ها (*)",
        )
        if not filename:
            return
        if not filename.casefold().endswith(".csv"):
            filename += ".csv"
        try:
            with open(filename, "w", newline="", encoding="utf-8-sig") as file:
                writer = csv.writer(file)
                writer.writerow(("زمان", "نوع تغییر", "مسیر", "جزئیات", "SHA-256"))
                writer.writerows(self.all_events)
        except OSError as error:
            QMessageBox.critical(self, "خطا در ذخیره", str(error))
            return
        QMessageBox.information(self, "گزارش ذخیره شد", f"گزارش در این مسیر ذخیره شد:\n{filename}")

    def load_csv(self):
        filename, _selected_filter = QFileDialog.getOpenFileName(
            self, "بارگذاری گزارش", "", "CSV (*.csv);;همه فایل‌ها (*)"
        )
        if not filename:
            return
        try:
            with open(filename, "r", newline="", encoding="utf-8-sig") as file:
                reader = csv.reader(file)
                header = next(reader, None)
                old_header = ["زمان", "نوع تغییر", "مسیر", "جزئیات"]
                new_header = old_header + ["SHA-256"]
                if header not in (old_header, new_header):
                    QMessageBox.critical(
                        self,
                        "گزارش نامعتبر",
                        "ساختار فایل CSV با گزارش‌های این برنامه سازگار نیست.",
                    )
                    return
                loaded_events = []
                for row in reader:
                    if len(row) != len(header):
                        raise ValueError("یکی از ردیف‌های گزارش تعداد ستون نامعتبر دارد.")
                    if len(row) == 4:
                        row.append("")
                    loaded_events.append(tuple(row))
        except (OSError, UnicodeError, csv.Error, ValueError) as error:
            QMessageBox.critical(self, "خطا در بارگذاری گزارش", str(error))
            return

        self.all_events.extend(loaded_events)
        self.refresh_table()
        self.status_label.setText(f"{len(loaded_events):,} رویداد از گزارش بارگذاری شد.")

    def closeEvent(self, event):
        self.closing = True
        if self.stop_event:
            self.stop_event.set()
        if self.hash_stop_event:
            self.hash_stop_event.set()
        event.accept()


if __name__ == "__main__":
    app = QApplication([])
    QCoreApplication.setApplicationName("ITShield Drive Monitor")
    try:
        window = DriveMonitorApp()
    except RuntimeError as error:
        QMessageBox.critical(None, "خطا در بارگذاری برنامه", str(error))
        raise SystemExit(1) from error
    window.show()
    app.exec()
