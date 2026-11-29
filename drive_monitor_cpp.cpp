#include <QAbstractItemView>
#include <QAction>
#include <QApplication>
#include <QByteArray>
#include <QCheckBox>
#include <QCloseEvent>
#include <QColor>
#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDateTime>
#include <QDesktopServices>
#include <QDir>
#include <QFile>
#include <QFileDevice>
#include <QFileDialog>
#include <QFileInfo>
#include <QFont>
#include <QFontDatabase>
#include <QGridLayout>
#include <QGroupBox>
#include <QHash>
#include <QHeaderView>
#include <QHBoxLayout>
#include <QIcon>
#include <QLabel>
#include <QList>
#include <QLineEdit>
#include <QLinearGradient>
#include <QListWidget>
#include <QMainWindow>
#include <QMenu>
#include <QMessageBox>
#include <QPainter>
#include <QPainterPath>
#include <QPair>
#include <QPointer>
#include <QPixmap>
#include <QProcess>
#include <QRegularExpression>
#include <QPushButton>
#include <QSet>
#include <QSettings>
#include <QStandardPaths>
#include <QStringList>
#include <QPen>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QTimer>
#include <QtAlgorithms>
#include <QtGlobal>
#include <QUrl>
#include <QUuid>
#include <QVBoxLayout>
#include <QVector>
#include <QWidget>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <filesystem>
#include <functional>
#include <mutex>
#include <queue>
#include <stdexcept>
#include <string>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

#ifdef Q_OS_WIN
#include <windows.h>
#include <winreg.h>
#endif

namespace fs = std::filesystem;

namespace {

constexpr int kMaxVisibleEvents = 5000;
constexpr qsizetype kEventsPerUiBatch = 32;
constexpr size_t kMaxPendingUiMessages = 64;
constexpr int kMaxMessagesPerUiTick = 4;
constexpr int kRansomwareChangeThreshold = 10;
constexpr int kRansomwareWindowSeconds = 5;

struct FileState {
    QString kind;
    qint64 size = 0;
    qint64 modified = 0;
    QString permissions;
};

struct Event {
    QString timestamp;
    QString change;
    QString path;
    QString details;
    QString hash;
};

struct RegistryState {
    QString hash;
    quint32 type = 0;
};

using Snapshot = QHash<QString, FileState>;
using RegistrySnapshot = QHash<QString, RegistryState>;

QString pathString(const fs::path &path)
{
#ifdef Q_OS_WIN
    return QString::fromStdWString(path.wstring());
#else
    return QString::fromStdString(path.string());
#endif
}

fs::path nativePath(const QString &path)
{
#ifdef Q_OS_WIN
    return fs::path(path.toStdWString());
#else
    return fs::path(path.toStdString());
#endif
}

QString normalizedPath(const QString &path)
{
    QString result = QDir::fromNativeSeparators(
        QDir::cleanPath(QFileInfo(path).absoluteFilePath()));
#ifdef Q_OS_WIN
    result = result.toCaseFolded();
#endif
    return result;
}

bool isWithinPath(const QString &path, const QString &root)
{
    const QString normalized = normalizedPath(path);
    QString normalizedRoot = normalizedPath(root);
    if (normalized == normalizedRoot) {
        return true;
    }
    if (!normalizedRoot.endsWith(QLatin1Char('/'))) {
        normalizedRoot += QLatin1Char('/');
    }
    return normalized.startsWith(normalizedRoot);
}

bool isExcludedPath(const QString &path, bool isDirectory, const QStringList &exclusions)
{
    for (const QString &excluded : exclusions) {
        const QFileInfo excludedInfo(excluded);
        if (excludedInfo.isAbsolute()) {
            if (isWithinPath(path, excluded)) {
                return true;
            }
        } else if (isDirectory) {
            if (QFileInfo(path).fileName().compare(excluded, Qt::CaseInsensitive) == 0) {
                return true;
            }
            const QString cleanExcluded =
                QDir::fromNativeSeparators(QDir::cleanPath(excluded));
            if (normalizedPath(path).endsWith(QLatin1Char('/') + cleanExcluded,
                                              Qt::CaseInsensitive)) {
                return true;
            }
        }
    }
    return false;
}

QStringList parseFilterValues(const QString &text)
{
    QStringList values = text.split(QRegularExpression(QStringLiteral("[;,]")),
                                    Qt::SkipEmptyParts);
    for (QString &value : values) {
        value = value.trimmed();
    }
    values.removeAll(QString());
    return values;
}

bool isExecutablePath(const QString &path)
{
    static const QSet<QString> extensions = {
        QStringLiteral("bat"), QStringLiteral("cmd"), QStringLiteral("com"),
        QStringLiteral("dll"), QStringLiteral("exe"), QStringLiteral("js"),
        QStringLiteral("jse"), QStringLiteral("lnk"), QStringLiteral("msi"),
        QStringLiteral("ps1"), QStringLiteral("scr"), QStringLiteral("vbe"),
        QStringLiteral("vbs"), QStringLiteral("wsf")
    };
    return extensions.contains(QFileInfo(path).suffix().toCaseFolded());
}

QString describeSize(qint64 size)
{
    static const QStringList units = {
        QStringLiteral("بایت"), QStringLiteral("KB"), QStringLiteral("MB"),
        QStringLiteral("GB"), QStringLiteral("TB")
    };
    double value = static_cast<double>(size);
    int unit = 0;
    while (value >= 1024.0 && unit < units.size() - 1) {
        value /= 1024.0;
        ++unit;
    }
    return unit == 0
        ? QStringLiteral("%1 %2").arg(static_cast<qint64>(value)).arg(units[unit])
        : QStringLiteral("%1 %2").arg(value, 0, 'f', 2).arg(units[unit]);
}

QString fileHash(const QString &path, const std::atomic_bool *stop = nullptr)
{
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) {
        throw std::runtime_error(file.errorString().toStdString());
    }

    QCryptographicHash hash(QCryptographicHash::Sha256);
    while (!file.atEnd()) {
        if (stop && stop->load()) {
            return {};
        }
        const QByteArray chunk = file.read(1024 * 1024);
        if (chunk.isEmpty() && file.error() != QFileDevice::NoError) {
            throw std::runtime_error(file.errorString().toStdString());
        }
        hash.addData(chunk);
    }
    return QString::fromLatin1(hash.result().toHex());
}

QString permissionFingerprint(const QString &path)
{
#ifdef Q_OS_WIN
    const auto getFileSecurity = ::GetFileSecurityW;
    const SECURITY_INFORMATION information =
        OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    DWORD required = 0;
    getFileSecurity(reinterpret_cast<LPCWSTR>(path.utf16()), information, nullptr, 0, &required);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || required == 0) {
        throw std::runtime_error("Unable to read the Windows security descriptor.");
    }

    QByteArray descriptor(static_cast<qsizetype>(required), Qt::Uninitialized);
    if (!getFileSecurity(reinterpret_cast<LPCWSTR>(path.utf16()), information,
                         reinterpret_cast<PSECURITY_DESCRIPTOR>(descriptor.data()),
                         required, &required)) {
        throw std::runtime_error("Unable to read the Windows security descriptor.");
    }
    descriptor.resize(static_cast<qsizetype>(required));
    return QString::fromLatin1(
        QCryptographicHash::hash(descriptor, QCryptographicHash::Sha256).toHex());
#else
    std::error_code error;
    const auto permissions = fs::status(nativePath(path), error).permissions();
    if (error) {
        throw std::runtime_error(error.message());
    }
    const auto bits = static_cast<unsigned int>(permissions);
    return QStringLiteral("%1").arg(bits, 4, 8, QLatin1Char('0'));
#endif
}

QVector<QString> startupFolders()
{
    QVector<QString> folders;
#ifdef Q_OS_WIN
    const QString userPrograms =
        QStandardPaths::writableLocation(QStandardPaths::ApplicationsLocation);
    const QString userStartup = QDir(userPrograms).filePath(QStringLiteral("Startup"));
    const QString commonStartup = QDir(qEnvironmentVariable("PROGRAMDATA")).filePath(
        QStringLiteral("Microsoft/Windows/Start Menu/Programs/StartUp"));
    for (const QString &folder : {userStartup, commonStartup}) {
        const bool duplicate = std::any_of(
            folders.cbegin(), folders.cend(),
            [&folder](const QString &existing) {
                return existing.compare(folder, Qt::CaseInsensitive) == 0;
            });
        if (QFileInfo(folder).isDir() && !duplicate) {
            folders.push_back(folder);
        }
    }
#endif
    return folders;
}

Snapshot scanDirectories(const QStringList &roots,
                         const QStringList &excludedDirectories,
                         const QStringList &excludedExtensions,
                         const std::atomic_bool &stop,
                         bool includePermissions,
                         int *errorCount,
                         const std::function<void(qsizetype)> &progress = {})
{
    Snapshot snapshot;
    int errors = 0;
    qsizetype visited = 0;
    QSet<QString> normalizedExtensions;
    for (QString extension : excludedExtensions) {
        if (!extension.startsWith(QLatin1Char('.'))) {
            extension.prepend(QLatin1Char('.'));
        }
        normalizedExtensions.insert(extension.toCaseFolded());
    }

    for (const QString &root : roots) {
        if (stop.load() || isExcludedPath(root, true, excludedDirectories)) {
            continue;
        }

        std::error_code error;
        const fs::path nativeRoot = nativePath(root);
        fs::recursive_directory_iterator iterator(
            nativeRoot, fs::directory_options::skip_permission_denied, error);
        const fs::recursive_directory_iterator end;
        if (error) {
            ++errors;
            continue;
        }

        while (iterator != end && !stop.load()) {
            ++visited;
            if (progress && visited % 5000 == 0) {
                progress(visited);
            }
            const fs::directory_entry entry = *iterator;
            const QString path = pathString(entry.path());
            std::error_code statusError;
            const fs::file_status linkStatus = entry.symlink_status(statusError);
            if (statusError) {
                ++errors;
                iterator.increment(error);
                if (error) {
                    ++errors;
                    error.clear();
                }
                continue;
            }

            const bool isSymlink = fs::is_symlink(linkStatus);
            const bool isDirectory = !isSymlink && fs::is_directory(linkStatus);
            if (isDirectory && isExcludedPath(path, true, excludedDirectories)) {
                iterator.disable_recursion_pending();
                iterator.increment(error);
                if (error) {
                    ++errors;
                    error.clear();
                }
                continue;
            }

            const QString extension = QLatin1Char('.') + QFileInfo(path).suffix().toCaseFolded();
            if (!isDirectory && normalizedExtensions.contains(extension)) {
                iterator.increment(error);
                if (error) {
                    ++errors;
                    error.clear();
                }
                continue;
            }

            qint64 size = 0;
            if (!isDirectory && !isSymlink) {
                const auto fileSize = entry.file_size(statusError);
                if (statusError) {
                    ++errors;
                    statusError.clear();
                } else {
                    size = static_cast<qint64>(fileSize);
                }
            }
            qint64 modified = 0;
            const auto writeTime = entry.last_write_time(statusError);
            if (statusError) {
                ++errors;
                statusError.clear();
            } else {
                modified = static_cast<qint64>(writeTime.time_since_epoch().count());
            }

            QString permissions;
            if (includePermissions && !isSymlink) {
                try {
                    permissions = permissionFingerprint(path);
                } catch (const std::exception &) {
                    ++errors;
                }
            }

            snapshot.insert(path, {
                isDirectory ? QStringLiteral("پوشه") : QStringLiteral("فایل"),
                size,
                modified,
                permissions
            });

            iterator.increment(error);
            if (error) {
                ++errors;
                error.clear();
            }
        }
    }

    if (errorCount) {
        *errorCount = errors;
    }
    return snapshot;
}

RegistrySnapshot scanStartupRegistry(int *errorCount)
{
    RegistrySnapshot snapshot;
    int errors = 0;
#ifdef Q_OS_WIN
    struct RegistryLocation {
        const wchar_t *hiveName;
        HKEY hive;
        const wchar_t *keyPath;
    };
    const RegistryLocation locations[] = {
        {L"HKCU", HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Run"},
        {L"HKCU", HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce"},
        {L"HKLM", HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion\\Run"},
        {L"HKLM", HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce"},
        {L"HKCU", HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run"},
        {L"HKLM", HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run"}
    };
    struct RegistryView {
        REGSAM flag;
        const wchar_t *name;
    };
    const RegistryView views[] = {
        {KEY_WOW64_32KEY, L"32-bit"},
        {KEY_WOW64_64KEY, L"64-bit"}
    };

    for (const RegistryLocation &location : locations) {
        for (const RegistryView &view : views) {
            HKEY key = nullptr;
            const LONG openResult =
                RegOpenKeyExW(location.hive, location.keyPath, 0, KEY_READ | view.flag, &key);
            if (openResult == ERROR_FILE_NOT_FOUND) {
                continue;
            }
            if (openResult != ERROR_SUCCESS) {
                ++errors;
                continue;
            }

            DWORD maxNameLength = 0;
            DWORD maxDataLength = 0;
            const LONG queryResult = RegQueryInfoKeyW(
                key, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
                &maxNameLength, &maxDataLength, nullptr, nullptr);
            if (queryResult != ERROR_SUCCESS) {
                ++errors;
                RegCloseKey(key);
                continue;
            }

            std::vector<wchar_t> name(static_cast<size_t>(maxNameLength) + 2);
            std::vector<BYTE> data(static_cast<size_t>(maxDataLength) + 2);
            for (DWORD index = 0;; ++index) {
                DWORD nameLength = static_cast<DWORD>(name.size() - 1);
                DWORD dataLength = static_cast<DWORD>(data.size());
                DWORD type = 0;
                const LONG result = RegEnumValueW(
                    key, index, name.data(), &nameLength, nullptr, &type,
                    data.data(), &dataLength);
                if (result == ERROR_NO_MORE_ITEMS) {
                    break;
                }
                if (result != ERROR_SUCCESS) {
                    ++errors;
                    break;
                }

                QByteArray raw(reinterpret_cast<const char *>(&type), sizeof(type));
                raw.append(reinterpret_cast<const char *>(data.data()),
                           static_cast<qsizetype>(dataLength));
                const QString valueHash = QString::fromLatin1(
                    QCryptographicHash::hash(raw, QCryptographicHash::Sha256).toHex());
                const QString identity =
                    QStringLiteral("registry://%1/%2/%3 [%4]")
                        .arg(QString::fromWCharArray(location.hiveName),
                             QString::fromWCharArray(location.keyPath),
                             QString::fromWCharArray(name.data(), static_cast<qsizetype>(nameLength)),
                             QString::fromWCharArray(view.name));
                snapshot.insert(identity, {valueHash, type});
            }
            RegCloseKey(key);
        }
    }
#endif
    if (errorCount) {
        *errorCount = errors;
    }
    return snapshot;
}

QString csvEscape(const QString &field)
{
    if (!field.contains(QLatin1Char(',')) && !field.contains(QLatin1Char('"')) &&
        !field.contains(QLatin1Char('\n')) && !field.contains(QLatin1Char('\r'))) {
        return field;
    }
    QString escaped = field;
    escaped.replace(QStringLiteral("\""), QStringLiteral("\"\""));
    return QLatin1Char('"') + escaped + QLatin1Char('"');
}

QVector<QStringList> parseCsv(const QString &text, bool *valid)
{
    QVector<QStringList> rows;
    QStringList row;
    QString field;
    bool quoted = false;
    *valid = true;

    for (qsizetype index = 0; index < text.size(); ++index) {
        const QChar character = text[index];
        if (quoted) {
            if (character == QLatin1Char('"')) {
                if (index + 1 < text.size() && text[index + 1] == QLatin1Char('"')) {
                    field += QLatin1Char('"');
                    ++index;
                } else {
                    quoted = false;
                }
            } else {
                field += character;
            }
        } else if (character == QLatin1Char('"') && field.isEmpty()) {
            quoted = true;
        } else if (character == QLatin1Char(',')) {
            row.push_back(field);
            field.clear();
        } else if (character == QLatin1Char('\n') || character == QLatin1Char('\r')) {
            if (character == QLatin1Char('\r') && index + 1 < text.size() &&
                text[index + 1] == QLatin1Char('\n')) {
                ++index;
            }
            row.push_back(field);
            field.clear();
            if (!row.isEmpty() && !(row.size() == 1 && row[0].isEmpty())) {
                rows.push_back(row);
            }
            row.clear();
        } else {
            field += character;
        }
    }

    if (quoted) {
        *valid = false;
        return {};
    }
    if (!field.isEmpty() || !row.isEmpty()) {
        row.push_back(field);
        rows.push_back(row);
    }
    return rows;
}

QIcon shieldCheckIcon()
{
    QIcon icon;
    for (const int size : {16, 32, 48, 64, 128}) {
        QPixmap pixmap(size, size);
        pixmap.fill(Qt::transparent);

        QPainter painter(&pixmap);
        painter.setRenderHint(QPainter::Antialiasing);
        painter.scale(size / 64.0, size / 64.0);

        QPainterPath shield;
        shield.moveTo(32, 4);
        shield.cubicTo(41, 9, 50, 12, 58, 14);
        shield.lineTo(56, 34);
        shield.cubicTo(55, 46, 46, 56, 32, 61);
        shield.cubicTo(18, 56, 9, 46, 8, 34);
        shield.lineTo(6, 14);
        shield.cubicTo(14, 12, 23, 9, 32, 4);
        shield.closeSubpath();

        QLinearGradient fill(12, 8, 50, 58);
        fill.setColorAt(0, QColor(QStringLiteral("#29B6C5")));
        fill.setColorAt(1, QColor(QStringLiteral("#13549A")));
        painter.setPen(QPen(QColor(QStringLiteral("#0E3D70")), 2));
        painter.setBrush(fill);
        painter.drawPath(shield);

        QPainterPath check;
        check.moveTo(18, 32);
        check.lineTo(27, 41);
        check.lineTo(46, 22);
        painter.setBrush(Qt::NoBrush);
        painter.setPen(QPen(Qt::white, 6, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
        painter.drawPath(check);

        icon.addPixmap(pixmap);
    }
    return icon;
}

} // namespace

class DriveMonitorApp final : public QMainWindow {
public:
    DriveMonitorApp()
        : settings_(QStringLiteral("DriveMonitor"), QStringLiteral("DriveMonitorCpp"))
    {
        setWindowTitle(QStringLiteral("ITShield Drive Monitor"));
        resize(1180, 820);
        setMinimumSize(900, 650);
        setLayoutDirection(Qt::RightToLeft);
        const QIcon appIcon = shieldCheckIcon();
        QApplication::setWindowIcon(appIcon);
        setWindowIcon(appIcon);

        const int regularFontId =
            QFontDatabase::addApplicationFont(QStringLiteral(":/fonts/Vazirmatn-Regular.ttf"));
        const int boldFontId =
            QFontDatabase::addApplicationFont(QStringLiteral(":/fonts/Vazirmatn-Bold.ttf"));
        if (regularFontId < 0 || boldFontId < 0) {
            throw std::runtime_error("Unable to load the embedded Vazirmatn fonts.");
        }
        const QStringList fontFamilies =
            QFontDatabase::applicationFontFamilies(regularFontId);
        if (fontFamilies.isEmpty()) {
            throw std::runtime_error("The embedded Vazirmatn font has no registered family.");
        }
        const QFont appFont(fontFamilies.constFirst(), 10);
        QApplication::setFont(appFont);
        setFont(appFont);

        canaryPath_ = settings_.value(QStringLiteral("canary_path")).toString();
        canaryDigest_ = settings_.value(QStringLiteral("canary_digest")).toString();
        buildUi();

        messageTimer_ = new QTimer(this);
        messageTimer_->setInterval(16);
        connect(messageTimer_, &QTimer::timeout, this, [this] { processMessages(); });
        messageTimer_->start();
    }

    ~DriveMonitorApp() override
    {
        monitorStop_.store(true);
        hashStop_.store(true);
        waitCondition_.notify_all();
        if (monitorThread_.joinable()) {
            monitorThread_.join();
        }
        if (hashThread_.joinable()) {
            hashThread_.join();
        }
    }

protected:
    void closeEvent(QCloseEvent *event) override
    {
        monitorStop_.store(true);
        hashStop_.store(true);
        waitCondition_.notify_all();
        messageSpaceCondition_.notify_all();
        event->accept();
    }

private:
    void buildUi()
    {
        auto *central = new QWidget(this);
        setCentralWidget(central);
        auto *layout = new QVBoxLayout(central);
        layout->setContentsMargins(12, 12, 12, 10);
        layout->setSpacing(8);

        auto *brandingRow = new QHBoxLayout;
        auto *logoLabel = new QLabel;
        logoLabel->setPixmap(windowIcon().pixmap(44, 44));
        logoLabel->setFixedSize(44, 44);
        logoLabel->setAlignment(Qt::AlignCenter);
        logoLabel->setAccessibleName(QStringLiteral("لوگوی سپر و تیک ITShield"));
        auto *brandTitle = new QLabel(QStringLiteral("ITShield Drive Monitor"));
        QFont titleFont = font();
        titleFont.setPointSize(16);
        titleFont.setWeight(QFont::DemiBold);
        brandTitle->setFont(titleFont);
        brandingRow->addWidget(logoLabel);
        brandingRow->addWidget(brandTitle);
        brandingRow->addStretch(1);
        layout->addLayout(brandingRow);

        auto *controls = new QGridLayout;
        controls->setHorizontalSpacing(8);
        controls->setVerticalSpacing(7);
        layout->addLayout(controls);

        controls->addWidget(
            new QLabel(QStringLiteral("مسیر پایش (انتخاب کل درایو ممکن است زمان‌بر باشد):")),
            0, 0);
        pathEntry_ = new QLineEdit;
        pathEntry_->setPlaceholderText(QStringLiteral("مسیر پوشه را وارد کنید یا «افزودن پوشه» را بزنید"));
        pathEntry_->setAlignment(Qt::AlignRight);
        controls->addWidget(pathEntry_, 0, 1);
        browseButton_ = new QPushButton(QStringLiteral("افزودن پوشه…"));
        controls->addWidget(browseButton_, 0, 2);
        connect(browseButton_, &QPushButton::clicked, this, [this] { browseRoot(); });

        rootsList_ = new QListWidget;
        rootsList_->setSelectionMode(QAbstractItemView::ExtendedSelection);
        rootsList_->setMaximumHeight(78);
        controls->addWidget(rootsList_, 1, 0, 1, 2);
        removeRootButton_ = new QPushButton(QStringLiteral("حذف مسیر انتخابی"));
        controls->addWidget(removeRootButton_, 1, 2);
        connect(removeRootButton_, &QPushButton::clicked, this, [this] { removeSelected(rootsList_); });

        controls->addWidget(new QLabel(QStringLiteral("پوشه‌های حساس:")), 2, 0);
        sensitiveList_ = new QListWidget;
        sensitiveList_->setMaximumHeight(58);
        sensitiveList_->addItems(settings_.value(QStringLiteral("sensitive_paths")).toStringList());
        controls->addWidget(sensitiveList_, 2, 1);
        auto *sensitiveButtons = new QVBoxLayout;
        addSensitiveButton_ = new QPushButton(QStringLiteral("افزودن…"));
        removeSensitiveButton_ = new QPushButton(QStringLiteral("حذف انتخابی"));
        sensitiveButtons->addWidget(addSensitiveButton_);
        sensitiveButtons->addWidget(removeSensitiveButton_);
        controls->addLayout(sensitiveButtons, 2, 2);
        connect(addSensitiveButton_, &QPushButton::clicked, this, [this] { addSensitiveFolder(); });
        connect(removeSensitiveButton_, &QPushButton::clicked, this,
                [this] { removeSensitiveFolders(); });

        controls->addWidget(
            new QLabel(QStringLiteral("نادیده‌گرفتن پوشه‌ها (نام/مسیر؛ با ; جدا):")), 3, 0);
        excludedDirectoriesEntry_ = new QLineEdit;
        excludedDirectoriesEntry_->setAlignment(Qt::AlignRight);
        controls->addWidget(excludedDirectoriesEntry_, 3, 1, 1, 2);

        controls->addWidget(
            new QLabel(QStringLiteral("نادیده‌گرفتن پسوندها (مثل .tmp؛ با ; جدا):")), 4, 0);
        excludedExtensionsEntry_ = new QLineEdit;
        excludedExtensionsEntry_->setAlignment(Qt::AlignRight);
        controls->addWidget(excludedExtensionsEntry_, 4, 1, 1, 2);

        controls->addWidget(new QLabel(QStringLiteral("فاصله بررسی (ثانیه):")), 5, 0);
        intervalEntry_ = new QLineEdit(QStringLiteral("5"));
        intervalEntry_->setMaximumWidth(110);
        intervalEntry_->setAlignment(Qt::AlignRight);
        controls->addWidget(intervalEntry_, 5, 1);
        controls->setColumnStretch(1, 1);

        auto *securityOptions = new QHBoxLayout;
        layout->addLayout(securityOptions);
        ransomwareCheck_ =
            new QCheckBox(QStringLiteral("ضدباج‌افزار: ۱۰ تغییر در ۵ ثانیه"));
        ransomwareCheck_->setChecked(true);
        ransomwareCheck_->setToolTip(
            QStringLiteral("هشدار بر اساس تغییرات کشف‌شده در اسکن‌هاست و جلوی رمزگذاری را نمی‌گیرد."));
        securityOptions->addWidget(ransomwareCheck_);
        startupCheck_ =
            new QCheckBox(QStringLiteral("پایش فایل‌های اجرایی و راه‌اندازی ویندوز"));
#ifdef Q_OS_WIN
        startupCheck_->setChecked(true);
#else
        startupCheck_->setEnabled(false);
#endif
        startupCheck_->setToolTip(
            QStringLiteral("پوشه‌های Startup و ورودی‌های Run/RunOnce رجیستری ویندوز پایش می‌شوند."));
        securityOptions->addWidget(startupCheck_);
        permissionsCheck_ =
            new QCheckBox(QStringLiteral("پایش تغییر مجوزها (ممکن است کند شود)"));
        permissionsCheck_->setToolTip(
            QStringLiteral("اثر انگشت ACL ویندوز یا مجوزهای سیستم‌عامل را مقایسه می‌کند."));
        securityOptions->addWidget(permissionsCheck_);
        securityOptions->addStretch(1);

        auto *actions = new QHBoxLayout;
        layout->addLayout(actions);
        startButton_ = new QPushButton(QStringLiteral("شروع پایش"));
        stopButton_ = new QPushButton(QStringLiteral("توقف"));
        stopButton_->setEnabled(false);
        exportButton_ = new QPushButton(QStringLiteral("ذخیره گزارش CSV…"));
        loadButton_ = new QPushButton(QStringLiteral("بارگذاری گزارش…"));
        hashButton_ = new QPushButton(QStringLiteral("هش‌گیری فایل/پوشه…"));
        cancelHashButton_ = new QPushButton(QStringLiteral("لغو هش‌گیری"));
        cancelHashButton_->setEnabled(false);
        for (QPushButton *button : {startButton_, stopButton_, exportButton_, loadButton_,
                                    hashButton_, cancelHashButton_}) {
            actions->addWidget(button);
        }
        actions->addStretch(1);
        connect(startButton_, &QPushButton::clicked, this, [this] { startMonitoring(); });
        connect(stopButton_, &QPushButton::clicked, this, [this] { stopMonitoring(); });
        connect(exportButton_, &QPushButton::clicked, this, [this] { exportCsv(); });
        connect(loadButton_, &QPushButton::clicked, this, [this] { loadCsv(); });
        connect(cancelHashButton_, &QPushButton::clicked, this, [this] { cancelHashing(); });
        auto *canaryGroup = new QGroupBox(QStringLiteral("تنظیم فایل طعمه (Canary)"));
        auto *canaryRow = new QHBoxLayout(canaryGroup);
        canaryButton_ = new QPushButton(QStringLiteral("انتخاب پوشه و ساخت فایل طعمه…"));
        canaryButton_->setMinimumWidth(250);
        canaryStatus_ = new QLabel;
        canaryStatus_->setAlignment(Qt::AlignRight | Qt::AlignVCenter);
        canaryStatus_->setWordWrap(true);
        canaryRow->addWidget(canaryButton_);
        canaryRow->addWidget(canaryStatus_, 1);
        layout->addWidget(canaryGroup);
        connect(canaryButton_, &QPushButton::clicked, this, [this] { configureCanary(); });

        auto *hashMenu = new QMenu(hashButton_);
        QAction *hashFileAction = hashMenu->addAction(QStringLiteral("انتخاب فایل…"));
        QAction *hashFolderAction = hashMenu->addAction(QStringLiteral("انتخاب پوشه و محتویات…"));
        connect(hashFileAction, &QAction::triggered, this, [this] { chooseHashFile(); });
        connect(hashFolderAction, &QAction::triggered, this, [this] { chooseHashFolder(); });
        hashButton_->setMenu(hashMenu);

        updateCanaryLabel();

        auto *searchRow = new QHBoxLayout;
        layout->addLayout(searchRow);
        notifyCheck_ = new QCheckBox(QStringLiteral("اعلان داخل برنامه"));
        notifyCheck_->setChecked(true);
        searchRow->addWidget(notifyCheck_);
        searchRow->addStretch(1);
        searchRow->addWidget(new QLabel(QStringLiteral("جستجو:")));
        searchEntry_ = new QLineEdit;
        searchEntry_->setAlignment(Qt::AlignRight);
        searchRow->addWidget(searchEntry_, 1);
        connect(searchEntry_, &QLineEdit::textChanged, this, [this] { refreshTable(); });

        statusLabel_ = new QLabel(
            QStringLiteral("آماده — ابتدا پوشه‌های موردنظر را اضافه کنید؛ پایش کل درایو ممکن است زمان‌بر باشد."));
        statusLabel_->setAlignment(Qt::AlignRight);
        layout->addWidget(statusLabel_);

        table_ = new QTableWidget(0, 5);
        table_->setHorizontalHeaderLabels(
            {QStringLiteral("SHA-256"), QStringLiteral("جزئیات"), QStringLiteral("مسیر"),
             QStringLiteral("نوع تغییر"), QStringLiteral("زمان")});
        table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
        table_->setSelectionBehavior(QAbstractItemView::SelectRows);
        table_->setSelectionMode(QAbstractItemView::SingleSelection);
        table_->setAlternatingRowColors(true);
        table_->verticalHeader()->setVisible(false);
        auto *header = table_->horizontalHeader();
        header->setSectionResizeMode(0, QHeaderView::Interactive);
        header->resizeSection(0, 470);
        header->setSectionResizeMode(1, QHeaderView::Interactive);
        header->resizeSection(1, 240);
        header->setSectionResizeMode(2, QHeaderView::Stretch);
        header->setSectionResizeMode(3, QHeaderView::ResizeToContents);
        header->setSectionResizeMode(4, QHeaderView::ResizeToContents);
        connect(header, &QHeaderView::sectionClicked, this,
                [this](int section) { sortBySection(section); });
        layout->addWidget(table_, 1);

        auto *footer = new QLabel(
            QStringLiteral("برای روان ماندن برنامه، فقط پوشه‌های لازم را انتخاب کنید. "
                           "هش‌گیری بازگشتی از «هش‌گیری فایل/پوشه» در دسترس است؛ "
                           "هشدارها مانع اجرای بدافزار نمی‌شوند."));
        footer->setAlignment(Qt::AlignRight);
        layout->addWidget(footer);
    }

    void addRoot(const QString &path)
    {
        const QString normalized = normalizedPath(path);
        for (int index = 0; index < rootsList_->count(); ++index) {
            if (normalizedPath(rootsList_->item(index)->text()) == normalized) {
                return;
            }
        }
        rootsList_->addItem(QFileInfo(path).absoluteFilePath());
    }

    void browseRoot()
    {
        const QString folder = QFileDialog::getExistingDirectory(
            this, QStringLiteral("انتخاب پوشه برای پایش"), pathEntry_->text());
        if (!folder.isEmpty()) {
            pathEntry_->setText(folder);
            addRoot(folder);
        }
    }

    void removeSelected(QListWidget *list)
    {
        qDeleteAll(list->selectedItems());
    }

    void addSensitiveFolder()
    {
        const QString folder =
            QFileDialog::getExistingDirectory(this, QStringLiteral("انتخاب پوشه حساس"));
        if (folder.isEmpty()) {
            return;
        }
        for (int index = 0; index < sensitiveList_->count(); ++index) {
            if (normalizedPath(sensitiveList_->item(index)->text()) == normalizedPath(folder)) {
                return;
            }
        }
        sensitiveList_->addItem(QFileInfo(folder).absoluteFilePath());
        saveSensitivePaths();
    }

    void removeSensitiveFolders()
    {
        removeSelected(sensitiveList_);
        saveSensitivePaths();
    }

    void saveSensitivePaths()
    {
        QStringList paths;
        for (int index = 0; index < sensitiveList_->count(); ++index) {
            paths.push_back(sensitiveList_->item(index)->text());
        }
        settings_.setValue(QStringLiteral("sensitive_paths"), paths);
        settings_.sync();
        if (settings_.status() != QSettings::NoError) {
            QMessageBox::critical(this, QStringLiteral("خطا در تنظیمات"),
                                  QStringLiteral("ذخیره پوشه‌های حساس ناموفق بود."));
        }
    }

    void configureCanary()
    {
        if (!canaryPath_.isEmpty()) {
            const auto answer = QMessageBox::question(
                this, QStringLiteral("جایگزینی فایل طعمه"),
                QStringLiteral("فایل طعمه قبلی حذف نمی‌شود و دیگر پایش نخواهد شد. ادامه می‌دهید؟"),
                QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
            if (answer != QMessageBox::Yes) {
                return;
            }
        }

        const QString folder =
            QFileDialog::getExistingDirectory(this, QStringLiteral("انتخاب محل فایل طعمه"));
        if (folder.isEmpty()) {
            return;
        }

        const QString canaryDirectory = QDir(folder).filePath(QStringLiteral(".drive_monitor_canary"));
        if (QFileInfo(canaryDirectory).isSymLink() || !QDir().mkpath(canaryDirectory)) {
            QMessageBox::critical(this, QStringLiteral("خطا در ساخت فایل طعمه"),
                                  QStringLiteral("ساخت پوشهٔ اختصاصی فایل طعمه ممکن نشد."));
            return;
        }
        const QString path = QDir(canaryDirectory).filePath(
            QStringLiteral("sentinel_%1.txt")
                .arg(QUuid::createUuid().toString(QUuid::WithoutBraces)));
        QFile file(path);
        if (!file.open(QIODevice::WriteOnly | QIODevice::NewOnly)) {
            QMessageBox::critical(this, QStringLiteral("خطا در ساخت فایل طعمه"),
                                  file.errorString());
            return;
        }
        const QByteArray contents =
            QByteArray("Drive Monitor harmless canary file.\nRandom identifier: ") +
            QUuid::createUuid().toString(QUuid::WithoutBraces).toUtf8() + '\n';
        if (file.write(contents) != contents.size()) {
            QMessageBox::critical(this, QStringLiteral("خطا در ساخت فایل طعمه"),
                                  file.errorString());
            file.remove();
            return;
        }
        file.close();

        try {
            canaryPath_ = path;
            canaryDigest_ = fileHash(path);
            settings_.setValue(QStringLiteral("canary_path"), canaryPath_);
            settings_.setValue(QStringLiteral("canary_digest"), canaryDigest_);
            settings_.sync();
            updateCanaryLabel();
            if (settings_.status() != QSettings::NoError) {
                QMessageBox::critical(
                    this, QStringLiteral("خطا در تنظیمات"),
                    QStringLiteral("فایل طعمه ساخته شد اما مسیر آن ذخیره نشد."));
            } else {
                QMessageBox::information(
                    this, QStringLiteral("فایل طعمه آماده است"),
                    QStringLiteral("فایل بی‌خطر ساخته شد؛ تغییر یا حذف آن هنگام پایش هشدار می‌دهد."));
            }
        } catch (const std::exception &error) {
            QMessageBox::critical(this, QStringLiteral("خطا در محاسبه هش"),
                                  QString::fromLocal8Bit(error.what()));
        }
    }

    void updateCanaryLabel()
    {
        canaryStatus_->setText(
            canaryPath_.isEmpty()
                ? QStringLiteral("هنوز ساخته نشده؛ پوشهٔ محل نگهداری را با دکمه انتخاب کنید.")
                : QStringLiteral("فایل طعمهٔ فعال: %1").arg(canaryPath_));
    }

    void chooseHashFile()
    {
        const QString path = QFileDialog::getOpenFileName(
            this, QStringLiteral("انتخاب فایل برای محاسبه هش"));
        if (!path.isEmpty()) {
            startHashing(path);
        }
    }

    void chooseHashFolder()
    {
        const QString path =
            QFileDialog::getExistingDirectory(this, QStringLiteral("انتخاب پوشه برای هش‌گیری"));
        if (!path.isEmpty()) {
            startHashing(path);
        }
    }

    void startHashing(const QString &target)
    {
        if (hashRunning_) {
            return;
        }
        const QFileInfo targetInfo(target);
        if (!targetInfo.exists() || targetInfo.isSymLink() ||
            (!targetInfo.isFile() && !targetInfo.isDir())) {
            QMessageBox::critical(this, QStringLiteral("مسیر نامعتبر"),
                                  QStringLiteral("فایل یا پوشه انتخاب‌شده قابل استفاده نیست."));
            return;
        }
        if (hashThread_.joinable()) {
            hashThread_.join();
        }

        hashStop_.store(false);
        hashRunning_ = true;
        hashButton_->setEnabled(false);
        cancelHashButton_->setEnabled(true);
        statusLabel_->setText(QStringLiteral("هش‌گیری شروع شد؛ پوشه‌های بزرگ ممکن است زمان‌بر باشند…"));
        hashThread_ = std::thread([this, target] {
            try {
                hashTargetWorker(target);
            } catch (const std::exception &error) {
                const QString message = QString::fromLocal8Bit(error.what());
                post([this, message] {
                    hashRunning_ = false;
                    hashButton_->setEnabled(true);
                    cancelHashButton_->setEnabled(false);
                    QMessageBox::critical(this, QStringLiteral("خطا در هش‌گیری"), message);
                });
            }
        });
    }

    void hashTargetWorker(const QString &target)
    {
        int count = 0;
        int errors = 0;
        QVector<Event> batch;
        auto lastProgressUpdate = std::chrono::steady_clock::now();
        auto addFile = [&](const QString &path) {
            if (hashStop_.load()) {
                return;
            }
            QString digest;
            QString details;
            try {
                digest = fileHash(path, &hashStop_);
                if (hashStop_.load()) {
                    return;
                }
                details = QStringLiteral("اندازه: %1").arg(describeSize(QFileInfo(path).size()));
            } catch (const std::exception &error) {
                ++errors;
                details = QStringLiteral("خطا در خواندن فایل: %1")
                              .arg(QString::fromLocal8Bit(error.what()));
            }
            batch.push_back({{}, QStringLiteral("محاسبه هش"), path, details, digest});
            ++count;
            if (batch.size() >= kEventsPerUiBatch) {
                postEvents(std::move(batch));
                batch.clear();
            }
            const auto now = std::chrono::steady_clock::now();
            if (now - lastProgressUpdate >= std::chrono::milliseconds(250)) {
                lastProgressUpdate = now;
                post([this, count, name = QFileInfo(path).fileName()] {
                    statusLabel_->setText(
                        QStringLiteral("در حال هش‌گیری — %1 فایل؛ %2").arg(count).arg(name));
                });
            }
        };

        const QFileInfo targetInfo(target);
        if (targetInfo.isFile()) {
            addFile(target);
        } else {
            std::error_code error;
            fs::recursive_directory_iterator iterator(
                nativePath(target), fs::directory_options::skip_permission_denied, error);
            const fs::recursive_directory_iterator end;
            if (error) {
                ++errors;
            }
            while (iterator != end && !hashStop_.load()) {
                const fs::directory_entry entry = *iterator;
                std::error_code entryError;
                const bool symlink = entry.is_symlink(entryError);
                if (entryError) {
                    ++errors;
                } else if (symlink) {
                    iterator.disable_recursion_pending();
                } else if (entry.is_regular_file(entryError)) {
                    if (entryError) {
                        ++errors;
                    } else {
                        addFile(pathString(entry.path()));
                    }
                }
                iterator.increment(error);
                if (error) {
                    ++errors;
                    error.clear();
                }
            }
        }

        if (!batch.isEmpty()) {
            postEvents(std::move(batch));
        }
        const bool cancelled = hashStop_.load();
        post([this, count, errors, cancelled] {
            hashRunning_ = false;
            hashButton_->setEnabled(true);
            cancelHashButton_->setEnabled(false);
            statusLabel_->setText(
                cancelled
                    ? QStringLiteral("هش‌گیری لغو شد؛ %1 فایل و %2 خطا.")
                          .arg(count).arg(errors)
                    : count == 0
                        ? QStringLiteral("هیچ فایلی در مسیر انتخاب‌شده پیدا نشد.")
                        : QStringLiteral("هش‌گیری تمام شد؛ %1 فایل و %2 خطا.")
                              .arg(count).arg(errors));
        });
    }

    void cancelHashing()
    {
        if (hashRunning_) {
            hashStop_.store(true);
            statusLabel_->setText(QStringLiteral("در حال لغو هش‌گیری…"));
        }
    }

    void startMonitoring()
    {
        QStringList roots;
        const QString typedPath = pathEntry_->text().trimmed();
        if (!typedPath.isEmpty()) {
            addRoot(typedPath);
        }
        for (int index = 0; index < rootsList_->count(); ++index) {
            const QString path = QFileInfo(rootsList_->item(index)->text()).absoluteFilePath();
            if (!roots.contains(path, Qt::CaseInsensitive)) {
                roots.push_back(path);
            }
        }

        const bool watchStartup = startupCheck_->isChecked();
        const QVector<QString> startupRoots = watchStartup ? startupFolders() : QVector<QString>();
        for (const QString &path : startupRoots) {
            const bool covered = std::any_of(roots.cbegin(), roots.cend(),
                [&path](const QString &root) { return isWithinPath(path, root); });
            if (!covered) {
                roots.push_back(path);
            }
        }
        QStringList invalid;
        for (const QString &root : roots) {
            if (!QFileInfo(root).isDir()) {
                invalid.push_back(root);
            }
        }
        if (roots.isEmpty() || !invalid.isEmpty()) {
            QMessageBox::critical(
                this, QStringLiteral("مسیر نامعتبر"),
                invalid.isEmpty()
                    ? QStringLiteral("حداقل یک پوشه معتبر انتخاب کنید.")
                    : QStringLiteral("این مسیرها معتبر نیستند:\n%1").arg(invalid.join('\n')));
            return;
        }
        const bool includesDriveRoot = std::any_of(
            roots.cbegin(), roots.cend(), [](const QString &root) {
                return normalizedPath(root) == normalizedPath(QDir(root).rootPath());
            });
        if (includesDriveRoot &&
            QMessageBox::warning(
                this, QStringLiteral("پایش کل درایو"),
                QStringLiteral("پایش کل درایو ممکن است زمان‌بر باشد و حافظه زیادی مصرف کند. "
                               "برای روان‌تر بودن برنامه، یک یا چند پوشه مشخص را انتخاب کنید. "
                               "با این حال ادامه می‌دهید؟"),
                QMessageBox::Yes | QMessageBox::No, QMessageBox::No) != QMessageBox::Yes) {
            return;
        }

        bool ok = false;
        const double interval = intervalEntry_->text().toDouble(&ok);
        if (!ok || interval < 1 || interval > 3600) {
            QMessageBox::critical(this, QStringLiteral("فاصله نامعتبر"),
                                  QStringLiteral("فاصله بررسی باید بین ۱ تا ۳۶۰۰ ثانیه باشد."));
            return;
        }
        if (ransomwareCheck_->isChecked() && interval > kRansomwareWindowSeconds) {
            QMessageBox::warning(
                this, QStringLiteral("فاصله بررسی زیاد است"),
                QStringLiteral("برای آستانه ضدباج‌افزار ۱۰ تغییر در ۵ ثانیه، فاصله را حداکثر ۵ ثانیه بگذارید."));
            return;
        }
        if (monitorThread_.joinable()) {
            monitorThread_.join();
        }

        QStringList sensitivePaths;
        for (int index = 0; index < sensitiveList_->count(); ++index) {
            sensitivePaths.push_back(sensitiveList_->item(index)->text());
        }
        saveSensitivePaths();
        QStringList exclusions = parseFilterValues(excludedDirectoriesEntry_->text());
        const QStringList excludedExtensions = parseFilterValues(excludedExtensionsEntry_->text());
        if (!canaryPath_.isEmpty()) {
            exclusions.push_back(QFileInfo(canaryPath_).absolutePath());
        }

        monitorStop_.store(false);
        monitorRunning_ = true;
        setMonitorControlsEnabled(false);
        statusLabel_->setText(QStringLiteral("در حال اسکن اولیه؛ لطفاً صبر کنید…"));
        const bool includePermissions = permissionsCheck_->isChecked();
        const bool detectBurst = ransomwareCheck_->isChecked();
        const QString canaryPath = canaryPath_;
        const QString canaryDigest = canaryDigest_;
        monitorThread_ = std::thread(
            [this, roots, interval, exclusions, excludedExtensions, sensitivePaths,
             includePermissions, watchStartup, detectBurst, canaryPath, canaryDigest] {
                try {
                    monitorWorker(roots, interval, exclusions, excludedExtensions, sensitivePaths,
                                  includePermissions, watchStartup, detectBurst,
                                  canaryPath, canaryDigest);
                } catch (const std::exception &error) {
                    const QString message = QString::fromLocal8Bit(error.what());
                    post([this, message] {
                        QMessageBox::critical(this, QStringLiteral("خطا در پایش"), message);
                    });
                    postFinishedMonitoring();
                }
            });
    }

    void setMonitorControlsEnabled(bool enabled)
    {
        const QList<QWidget *> widgets{
            pathEntry_, browseButton_, rootsList_, removeRootButton_, sensitiveList_,
            addSensitiveButton_, removeSensitiveButton_, excludedDirectoriesEntry_,
            excludedExtensionsEntry_, intervalEntry_, ransomwareCheck_, permissionsCheck_,
            canaryButton_
        };
        for (QWidget *widget : widgets) {
            widget->setEnabled(enabled);
        }
#ifdef Q_OS_WIN
        startupCheck_->setEnabled(enabled);
#else
        startupCheck_->setEnabled(false);
#endif
        startButton_->setEnabled(enabled);
        stopButton_->setEnabled(!enabled);
    }

    void stopMonitoring()
    {
        if (monitorRunning_) {
            monitorStop_.store(true);
            waitCondition_.notify_all();
            statusLabel_->setText(QStringLiteral("در حال توقف پایش…"));
        }
    }

    void monitorWorker(const QStringList &roots,
                       double interval,
                       const QStringList &excludedDirectories,
                       const QStringList &excludedExtensions,
                       const QStringList &sensitivePaths,
                       bool includePermissions,
                       bool watchStartup,
                       bool detectBurst,
                       const QString &canaryPath,
                       const QString &canaryDigest)
    {
        const auto reportProgress = [this](qsizetype visited) {
            post([this, visited] {
                statusLabel_->setText(
                    QStringLiteral("در حال اسکن — %1 مورد بررسی شد…").arg(visited));
            });
        };
        int errors = 0;
        Snapshot previous =
            scanDirectories(roots, excludedDirectories, excludedExtensions,
                            monitorStop_, includePermissions, &errors, reportProgress);
        if (monitorStop_.load()) {
            postFinishedMonitoring();
            return;
        }
        int registryErrors = 0;
        RegistrySnapshot previousRegistry;
        if (watchStartup) {
            previousRegistry = scanStartupRegistry(&registryErrors);
        }
        post([this, count = previous.size(), errors = errors + registryErrors] {
            statusLabel_->setText(
                QStringLiteral("پایش فعال — %1 مورد در اسکن اولیه؛ %2 خطا")
                    .arg(count).arg(errors));
        });

        bool canaryAlerted = false;
        const QString initialCanaryError = canaryTamperReason(canaryPath, canaryDigest);
        if (!initialCanaryError.isEmpty()) {
            canaryAlerted = true;
            postCanaryAlert(initialCanaryError, canaryPath);
        }

        std::deque<std::chrono::steady_clock::time_point> recentChanges;
        bool ransomwareAlerted = false;
        const QVector<QString> startupRoots = watchStartup ? startupFolders() : QVector<QString>();

        while (!waitForInterval(interval)) {
            const auto scanStarted = std::chrono::steady_clock::now();
            int currentErrors = 0;
            Snapshot current =
                scanDirectories(roots, excludedDirectories, excludedExtensions,
                                monitorStop_, includePermissions, &currentErrors, reportProgress);
            if (monitorStop_.load()) {
                break;
            }
            QVector<Event> events;
            QVector<QPair<QString, QStringList>> securityAlerts;
            appendFileEvents(previous, current, sensitivePaths, startupRoots,
                             includePermissions, &events, &securityAlerts);
            if (monitorStop_.load()) {
                break;
            }

            int currentRegistryErrors = 0;
            if (watchStartup) {
                const RegistrySnapshot currentRegistry =
                    scanStartupRegistry(&currentRegistryErrors);
                const QVector<Event> registryEvents =
                    makeRegistryEvents(previousRegistry, currentRegistry);
                for (const Event &event : registryEvents) {
                    events.push_back(event);
                    securityAlerts.push_back(
                        {event.path, {QStringLiteral("تغییر ورودی Startup رجیستری")}});
                }
                previousRegistry = currentRegistry;
            }

            if (!canaryPath.isEmpty() && !canaryAlerted) {
                const QString reason = canaryTamperReason(canaryPath, canaryDigest);
                if (!reason.isEmpty()) {
                    canaryAlerted = true;
                    postCanaryAlert(reason, canaryPath);
                }
            }

            const auto eventTime = std::chrono::steady_clock::now();
            const double scanDuration =
                std::chrono::duration<double>(eventTime - scanStarted).count();
            int fileEventCount = 0;
            QString lastFileEventPath;
            for (const Event &event : events) {
                if (!event.path.startsWith(QStringLiteral("registry://"))) {
                    ++fileEventCount;
                    lastFileEventPath = event.path;
                }
            }

            if (detectBurst && scanDuration <= kRansomwareWindowSeconds) {
                for (int index = 0; index < fileEventCount; ++index) {
                    recentChanges.push_back(eventTime);
                }
                while (!recentChanges.empty() &&
                       std::chrono::duration<double>(eventTime - recentChanges.front()).count() >
                           kRansomwareWindowSeconds) {
                    recentChanges.pop_front();
                }
                if (recentChanges.size() >= kRansomwareChangeThreshold && !ransomwareAlerted) {
                    securityAlerts.push_back(
                        {lastFileEventPath,
                         {QStringLiteral("جهش غیرعادی تغییرات؛ احتمال فعالیت باج‌افزار")}});
                    ransomwareAlerted = true;
                } else if (recentChanges.size() < kRansomwareChangeThreshold) {
                    ransomwareAlerted = false;
                }
            } else {
                recentChanges.clear();
                ransomwareAlerted = false;
            }

            postEvents(std::move(events));
            if (!securityAlerts.isEmpty()) {
                post([this, securityAlerts = std::move(securityAlerts)] {
                    showSecurityAlert(securityAlerts);
                });
            }

            previous = std::move(current);
            const int totalErrors = currentErrors + currentRegistryErrors;
            post([this, count = previous.size(), changes = fileEventCount,
                  totalErrors, scanDuration, detectBurst] {
                QString suffix;
                if (totalErrors) {
                    suffix = QStringLiteral("؛ %1 خطا").arg(totalErrors);
                }
                if (detectBurst && scanDuration > kRansomwareWindowSeconds) {
                    suffix += QStringLiteral("؛ این دور طولانی بود و هشدار ضدباج‌افزار ممکن است دقیق نباشد");
                }
                statusLabel_->setText(
                    QStringLiteral("پایش فعال — %1 تغییر؛ %2 مورد بررسی شد%3")
                        .arg(changes).arg(count).arg(suffix));
                if (changes && notifyCheck_->isChecked()) {
                    showNotification(changes);
                }
            });
        }

        postFinishedMonitoring();
    }

    void appendFileEvents(const Snapshot &previous,
                          const Snapshot &current,
                          const QStringList &sensitivePaths,
                          const QVector<QString> &startupRoots,
                          bool includePermissions,
                          QVector<Event> *events,
                          QVector<QPair<QString, QStringList>> *securityAlerts)
    {
        const auto describeSecurity = [&](const QString &path) {
            QStringList reasons;
            if (std::any_of(sensitivePaths.cbegin(), sensitivePaths.cend(),
                            [&path](const QString &root) { return isWithinPath(path, root); })) {
                reasons.push_back(QStringLiteral("مسیر حساس"));
            }
            if (std::any_of(startupRoots.cbegin(), startupRoots.cend(),
                            [&path](const QString &root) { return isWithinPath(path, root); })) {
                reasons.push_back(QStringLiteral("مسیر راه‌اندازی ویندوز"));
            }
            if (isExecutablePath(path)) {
                reasons.push_back(QStringLiteral("فایل اجرایی/اسکریپت"));
            }
            return reasons;
        };
        const auto addEvent = [&](QString change, const QString &path, QString details,
                                  QString hash = {}) {
            const QStringList reasons = describeSecurity(path);
            if (!reasons.isEmpty()) {
                details += QStringLiteral("؛ هشدار امنیتی: %1").arg(reasons.join(QStringLiteral(", ")));
                securityAlerts->push_back({path, reasons});
            }
            events->push_back({{}, std::move(change), path, std::move(details), std::move(hash)});
        };

        for (auto iterator = current.cbegin();
             iterator != current.cend() && !monitorStop_.load(); ++iterator) {
            if (!previous.contains(iterator.key())) {
                const FileState &entry = iterator.value();
                QString details = QStringLiteral("%1؛ اندازه: %2")
                                      .arg(entry.kind, describeSize(entry.size));
                QString digest;
                if (entry.kind == QStringLiteral("فایل") && !QFileInfo(iterator.key()).isSymLink()) {
                    try {
                        digest = fileHash(iterator.key(), &monitorStop_);
                    } catch (const std::exception &error) {
                        details += QStringLiteral("؛ خطا در محاسبه هش: %1")
                                       .arg(QString::fromLocal8Bit(error.what()));
                    }
                } else if (entry.kind == QStringLiteral("فایل")) {
                    details += QStringLiteral("؛ پیوند نمادین است و محتوای مقصد هش نشد");
                }
                addEvent(QStringLiteral("ایجاد"), iterator.key(), details, digest);
            }
        }

        for (auto iterator = previous.cbegin();
             iterator != previous.cend() && !monitorStop_.load(); ++iterator) {
            if (!current.contains(iterator.key())) {
                const FileState &entry = iterator.value();
                addEvent(QStringLiteral("حذف"), iterator.key(),
                         QStringLiteral("%1؛ اندازه قبلی: %2")
                             .arg(entry.kind, describeSize(entry.size)));
            }
        }

        for (auto iterator = current.cbegin();
             iterator != current.cend() && !monitorStop_.load(); ++iterator) {
            const auto old = previous.constFind(iterator.key());
            if (old == previous.cend()) {
                continue;
            }
            const FileState &now = iterator.value();
            const FileState &before = old.value();
            if (now.kind == QStringLiteral("فایل") &&
                (now.size != before.size || now.modified != before.modified) &&
                !QFileInfo(iterator.key()).isSymLink()) {
                QString details = QStringLiteral("اندازه: %1 ← %2")
                                      .arg(describeSize(before.size), describeSize(now.size));
                QString digest;
                try {
                    digest = fileHash(iterator.key(), &monitorStop_);
                } catch (const std::exception &error) {
                    details += QStringLiteral("؛ خطا در محاسبه هش: %1")
                                   .arg(QString::fromLocal8Bit(error.what()));
                }
                addEvent(QStringLiteral("ویرایش"), iterator.key(), details, digest);
            }

            if (includePermissions && !before.permissions.isEmpty() &&
                !now.permissions.isEmpty() && before.permissions != now.permissions) {
                QStringList reasons{QStringLiteral("تغییر مجوز دسترسی")};
                if (std::any_of(sensitivePaths.cbegin(), sensitivePaths.cend(),
                                [&iterator](const QString &root) {
                                    return isWithinPath(iterator.key(), root);
                                })) {
                    reasons.push_back(QStringLiteral("مسیر حساس"));
                }
                securityAlerts->push_back({iterator.key(), reasons});
                events->push_back({
                    {}, QStringLiteral("تغییر مجوز"), iterator.key(),
                    QStringLiteral("اثر انگشت مجوز قبلی: %1؛ جدید: %2")
                        .arg(before.permissions, now.permissions), {}
                });
            }
        }
    }

    QVector<Event> makeRegistryEvents(const RegistrySnapshot &previous,
                                     const RegistrySnapshot &current) const
    {
        QVector<Event> events;
        for (auto iterator = current.cbegin(); iterator != current.cend(); ++iterator) {
            if (!previous.contains(iterator.key())) {
                const QString valueName = registryValueName(iterator.key());
                events.push_back({
                    {}, QStringLiteral("ایجاد"), iterator.key(),
                    QStringLiteral("ورودی Startup جدید؛ نام: %1؛ نوع داده: %2")
                        .arg(valueName).arg(iterator->type),
                    iterator->hash
                });
            }
        }
        for (auto iterator = previous.cbegin(); iterator != previous.cend(); ++iterator) {
            if (!current.contains(iterator.key())) {
                events.push_back({
                    {}, QStringLiteral("حذف"), iterator.key(),
                    QStringLiteral("ورودی Startup حذف شد؛ نام: %1")
                        .arg(registryValueName(iterator.key())),
                    iterator->hash
                });
            }
        }
        for (auto iterator = current.cbegin(); iterator != current.cend(); ++iterator) {
            const auto old = previous.constFind(iterator.key());
            if (old != previous.cend() &&
                (old->hash != iterator->hash || old->type != iterator->type)) {
                events.push_back({
                    {}, QStringLiteral("ویرایش"), iterator.key(),
                    QStringLiteral("ورودی Startup ویرایش شد؛ نام: %1؛ نوع داده: %2")
                        .arg(registryValueName(iterator.key())).arg(iterator->type),
                    iterator->hash
                });
            }
        }
        return events;
    }

    QString registryValueName(const QString &identity) const
    {
        QString result = identity.section(QLatin1Char('/'), -1);
        return result.section(QStringLiteral(" ["), 0, 0);
    }

    QString canaryTamperReason(const QString &path, const QString &expectedHash) const
    {
        if (path.isEmpty()) {
            return {};
        }
        const QFileInfo info(path);
        if (info.isSymLink()) {
            return QStringLiteral("فایل طعمه به پیوند نمادین تبدیل شده است.");
        }
        if (!info.isFile()) {
            return QStringLiteral("فایل طعمه حذف شده یا در دسترس نیست.");
        }
        if (expectedHash.isEmpty()) {
            return QStringLiteral("اثر انگشت امن فایل طعمه ذخیره نشده است.");
        }
        try {
            if (fileHash(path) != expectedHash) {
                return QStringLiteral("محتوای فایل طعمه تغییر کرده است.");
            }
        } catch (const std::exception &error) {
            return QStringLiteral("خواندن فایل طعمه ناموفق بود: %1")
                .arg(QString::fromLocal8Bit(error.what()));
        }
        return {};
    }

    bool waitForInterval(double seconds)
    {
        std::unique_lock<std::mutex> lock(waitMutex_);
        return waitCondition_.wait_for(
            lock, std::chrono::duration<double>(seconds),
            [this] { return monitorStop_.load(); });
    }

    void post(std::function<void()> action)
    {
        std::unique_lock<std::mutex> lock(messageMutex_);
        messageSpaceCondition_.wait(lock, [this] {
            return messages_.size() < kMaxPendingUiMessages ||
                   (monitorStop_.load() && hashStop_.load());
        });
        messages_.push(std::move(action));
    }

    void postEvents(QVector<Event> events)
    {
        for (qsizetype start = 0; start < events.size(); start += kEventsPerUiBatch) {
            const qsizetype end = qMin(start + kEventsPerUiBatch, events.size());
            QVector<Event> batch;
            batch.reserve(end - start);
            for (qsizetype index = start; index < end; ++index) {
                batch.push_back(std::move(events[index]));
            }
            post([this, batch = std::move(batch)]() mutable {
                addEvents(std::move(batch));
            });
        }
    }

    void processMessages()
    {
        for (int processed = 0; processed < kMaxMessagesPerUiTick; ++processed) {
            std::function<void()> action;
            {
                std::lock_guard<std::mutex> lock(messageMutex_);
                if (messages_.empty()) {
                    break;
                }
                action = std::move(messages_.front());
                messages_.pop();
            }
            messageSpaceCondition_.notify_one();
            action();
        }
    }

    void postCanaryAlert(const QString &reason, const QString &path)
    {
        post([this, reason, path] {
            Event event{{}, QStringLiteral("هشدار فایل طعمه"), path, reason, {}};
            addEvent(event);
            showSecurityAlert({{path, {reason}}}, true);
        });
    }

    void postFinishedMonitoring()
    {
        post([this] {
            monitorRunning_ = false;
            setMonitorControlsEnabled(true);
            if (statusLabel_->text().startsWith(QStringLiteral("در حال"))) {
                statusLabel_->setText(QStringLiteral("پایش متوقف شد."));
            }
        });
    }

    void addEvent(Event event)
    {
        QVector<Event> batch;
        batch.push_back(std::move(event));
        addEvents(std::move(batch));
    }

    void addEvents(QVector<Event> batch)
    {
        if (batch.isEmpty()) {
            return;
        }
        const QString timestamp =
            QDateTime::currentDateTime().toString(QStringLiteral("yyyy-MM-dd HH:mm:ss"));
        for (Event &event : batch) {
            if (event.timestamp.isEmpty()) {
                event.timestamp = timestamp;
            }
        }
        for (Event &event : batch) {
            events_.push_back(std::move(event));
        }
        if (sortColumn_ >= 0) {
            refreshTable();
            return;
        }
        table_->setUpdatesEnabled(false);
        const qsizetype firstNewEvent = events_.size() - batch.size();
        for (qsizetype index = firstNewEvent; index < events_.size(); ++index) {
            const Event &event = events_[index];
            if (matchesSearch(event)) {
                insertTableRecord(event);
            }
        }
        while (table_->rowCount() > kMaxVisibleEvents) {
            table_->removeRow(0);
        }
        table_->setUpdatesEnabled(true);
        table_->viewport()->update();
        table_->scrollToBottom();
    }

    bool matchesSearch(const Event &event) const
    {
        const QString text = (event.timestamp + QLatin1Char(' ') + event.change +
                              QLatin1Char(' ') + event.path + QLatin1Char(' ') +
                              event.details + QLatin1Char(' ') + event.hash).toCaseFolded();
        return text.contains(searchEntry_->text().trimmed().toCaseFolded());
    }

    void insertTableRecord(const Event &event)
    {
        const int row = table_->rowCount();
        table_->insertRow(row);
        const QStringList values{event.hash, event.details, event.path, event.change, event.timestamp};
        for (int column = 0; column < values.size(); ++column) {
            auto *item = new QTableWidgetItem(values[column]);
            if (column == 0) {
                item->setFont(QFont(QStringLiteral("Consolas"), 9));
                item->setTextAlignment(Qt::AlignLeft | Qt::AlignVCenter);
                item->setToolTip(values[column]);
            } else {
                item->setTextAlignment(Qt::AlignRight | Qt::AlignVCenter);
            }
            table_->setItem(row, column, item);
        }
    }

    void refreshTable()
    {
        QVector<Event> visible;
        for (const Event &event : events_) {
            if (matchesSearch(event)) {
                visible.push_back(event);
            }
        }
        if (visible.size() > kMaxVisibleEvents) {
            visible = visible.mid(visible.size() - kMaxVisibleEvents);
        }
        if (sortColumn_ >= 0) {
            std::stable_sort(visible.begin(), visible.end(), [this](const Event &left,
                                                                    const Event &right) {
                const QString leftValue = sortValue(left, sortColumn_);
                const QString rightValue = sortValue(right, sortColumn_);
                const int comparison = leftValue.compare(rightValue, Qt::CaseInsensitive);
                return sortReverse_ ? comparison > 0 : comparison < 0;
            });
        }
        table_->setUpdatesEnabled(false);
        table_->setRowCount(0);
        for (const Event &event : visible) {
            insertTableRecord(event);
        }
        table_->setUpdatesEnabled(true);
        table_->viewport()->update();
    }

    QString sortValue(const Event &event, int column) const
    {
        switch (column) {
        case 0: return event.hash;
        case 1: return event.details;
        case 2: return event.path;
        case 3: return event.change;
        default: return event.timestamp;
        }
    }

    void sortBySection(int section)
    {
        if (section == sortColumn_) {
            sortReverse_ = !sortReverse_;
        } else {
            sortColumn_ = section;
            sortReverse_ = false;
        }
        refreshTable();
    }

    void showNotification(int changes)
    {
        if (notificationBox_) {
            notificationBox_->close();
        }
        auto *box = new QMessageBox(QMessageBox::Information,
                                    QStringLiteral("تغییر در فایل‌ها"),
                                    QStringLiteral("%1 تغییر جدید شناسایی شد.").arg(changes),
                                    QMessageBox::Close, this);
        box->button(QMessageBox::Close)->setText(QStringLiteral("بستن"));
        box->setAttribute(Qt::WA_DeleteOnClose);
        box->setWindowModality(Qt::NonModal);
        notificationBox_ = box;
        connect(box, &QMessageBox::finished, this, [this, box] {
            if (notificationBox_ == box) {
                notificationBox_ = nullptr;
            }
        });
        box->show();
        QTimer::singleShot(5000, box, [box] { box->accept(); });
    }

    void showSecurityAlert(const QVector<QPair<QString, QStringList>> &alerts,
                           bool critical = false)
    {
        QStringList lines;
        QSet<QString> seen;
        QString openPath;
        bool omitted = false;
        for (const auto &alert : alerts) {
            if (openPath.isEmpty()) {
                openPath = alert.first;
            }
            for (const QString &reason : alert.second) {
                const QString key = alert.first + QLatin1Char('|') + reason;
                if (seen.contains(key)) {
                    continue;
                }
                seen.insert(key);
                if (lines.size() < 8) {
                    lines.push_back(alert.first + QStringLiteral("\n  ") + reason);
                } else {
                    omitted = true;
                }
            }
        }
        if (omitted) {
            lines.push_back(QStringLiteral("هشدارهای بیشتری نیز ثبت شده‌اند."));
        }

        QMessageBox box(this);
        box.setWindowTitle(QStringLiteral("هشدار امنیتی"));
        box.setIcon(critical ? QMessageBox::Critical : QMessageBox::Warning);
        box.setText(lines.join(QStringLiteral("\n\n")));
        QPushButton *stopButton = box.addButton(QStringLiteral("توقف پایش"),
                                                QMessageBox::DestructiveRole);
        QPushButton *openButton = box.addButton(QStringLiteral("بازکردن محل"),
                                                QMessageBox::ActionRole);
        QPushButton *continueButton = box.addButton(QStringLiteral("ادامه پایش"),
                                                    QMessageBox::AcceptRole);
        box.setDefaultButton(continueButton);

        messageTimer_->stop();
        box.exec();
        messageTimer_->start();
        if (box.clickedButton() == stopButton) {
            stopMonitoring();
        } else if (box.clickedButton() == openButton && !openPath.isEmpty()) {
            if (openPath.startsWith(QStringLiteral("registry://"))) {
#ifdef Q_OS_WIN
                QProcess::startDetached(QStringLiteral("regedit.exe"));
#endif
            } else {
                const QFileInfo info(openPath);
                const QString folder = info.isDir() ? openPath : info.absolutePath();
                if (!QDesktopServices::openUrl(QUrl::fromLocalFile(folder))) {
                    QMessageBox::warning(this, QStringLiteral("بازکردن محل ناموفق بود"),
                                         QStringLiteral("امکان بازکردن مسیر هشدار وجود ندارد."));
                }
            }
        }
    }

    void exportCsv()
    {
        if (events_.isEmpty()) {
            QMessageBox::information(this, QStringLiteral("گزارش"),
                                     QStringLiteral("هنوز تغییری ثبت نشده است."));
            return;
        }
        QString path = QFileDialog::getSaveFileName(
            this, QStringLiteral("ذخیره گزارش"), QStringLiteral("drive_changes.csv"),
            QStringLiteral("CSV (*.csv);;همه فایل‌ها (*)"));
        if (path.isEmpty()) {
            return;
        }
        if (!path.endsWith(QStringLiteral(".csv"), Qt::CaseInsensitive)) {
            path += QStringLiteral(".csv");
        }
        QFile file(path);
        if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
            QMessageBox::critical(this, QStringLiteral("خطا در ذخیره"), file.errorString());
            return;
        }
        QByteArray output = QByteArray::fromHex("efbbbf");
        auto writeRow = [&output](const QStringList &fields) {
            QStringList escaped;
            for (const QString &field : fields) {
                escaped.push_back(csvEscape(field));
            }
            output += escaped.join(QLatin1Char(',')).toUtf8();
            output += '\n';
        };
        writeRow({QStringLiteral("زمان"), QStringLiteral("نوع تغییر"), QStringLiteral("مسیر"),
                  QStringLiteral("جزئیات"), QStringLiteral("SHA-256")});
        for (const Event &event : events_) {
            writeRow({event.timestamp, event.change, event.path, event.details, event.hash});
        }
        if (file.write(output) != output.size()) {
            QMessageBox::critical(this, QStringLiteral("خطا در ذخیره"), file.errorString());
            return;
        }
        QMessageBox::information(this, QStringLiteral("گزارش ذخیره شد"),
                                 QStringLiteral("گزارش با موفقیت ذخیره شد."));
    }

    void loadCsv()
    {
        const QString path =
            QFileDialog::getOpenFileName(this, QStringLiteral("بارگذاری گزارش"), {},
                                         QStringLiteral("CSV (*.csv);;همه فایل‌ها (*)"));
        if (path.isEmpty()) {
            return;
        }
        QFile file(path);
        if (!file.open(QIODevice::ReadOnly)) {
            QMessageBox::critical(this, QStringLiteral("خطا در بارگذاری"), file.errorString());
            return;
        }
        QString content = QString::fromUtf8(file.readAll());
        if (!content.isEmpty() && content.front() == QChar::ByteOrderMark) {
            content.remove(0, 1);
        }
        bool valid = false;
        const QVector<QStringList> rows = parseCsv(content, &valid);
        const QStringList oldHeader{QStringLiteral("زمان"), QStringLiteral("نوع تغییر"),
                                    QStringLiteral("مسیر"), QStringLiteral("جزئیات")};
        QStringList newHeader = oldHeader;
        newHeader.push_back(QStringLiteral("SHA-256"));
        if (!valid || rows.isEmpty() ||
            (rows.front() != oldHeader && rows.front() != newHeader)) {
            QMessageBox::critical(this, QStringLiteral("گزارش نامعتبر"),
                                  QStringLiteral("ساختار CSV با گزارش‌های برنامه سازگار نیست."));
            return;
        }

        QVector<Event> loaded;
        const int expectedColumns = rows.front().size();
        for (int index = 1; index < rows.size(); ++index) {
            const QStringList &row = rows[index];
            if (row.size() != expectedColumns) {
                QMessageBox::critical(this, QStringLiteral("گزارش نامعتبر"),
                                      QStringLiteral("تعداد ستون‌های یکی از ردیف‌ها نادرست است."));
                return;
            }
            loaded.push_back({row[0], row[1], row[2], row[3],
                              row.size() == 5 ? row[4] : QString()});
        }
        events_ += loaded;
        refreshTable();
        statusLabel_->setText(QStringLiteral("%1 رویداد از گزارش بارگذاری شد.").arg(loaded.size()));
    }

    QSettings settings_;
    QTimer *messageTimer_ = nullptr;
    QLineEdit *pathEntry_ = nullptr;
    QListWidget *rootsList_ = nullptr;
    QListWidget *sensitiveList_ = nullptr;
    QLineEdit *excludedDirectoriesEntry_ = nullptr;
    QLineEdit *excludedExtensionsEntry_ = nullptr;
    QLineEdit *intervalEntry_ = nullptr;
    QLineEdit *searchEntry_ = nullptr;
    QLabel *statusLabel_ = nullptr;
    QLabel *canaryStatus_ = nullptr;
    QTableWidget *table_ = nullptr;
    QPushButton *browseButton_ = nullptr;
    QPushButton *removeRootButton_ = nullptr;
    QPushButton *addSensitiveButton_ = nullptr;
    QPushButton *removeSensitiveButton_ = nullptr;
    QPushButton *startButton_ = nullptr;
    QPushButton *stopButton_ = nullptr;
    QPushButton *exportButton_ = nullptr;
    QPushButton *loadButton_ = nullptr;
    QPushButton *hashButton_ = nullptr;
    QPushButton *cancelHashButton_ = nullptr;
    QPushButton *canaryButton_ = nullptr;
    QCheckBox *ransomwareCheck_ = nullptr;
    QCheckBox *startupCheck_ = nullptr;
    QCheckBox *permissionsCheck_ = nullptr;
    QCheckBox *notifyCheck_ = nullptr;
    QPointer<QMessageBox> notificationBox_;
    QString canaryPath_;
    QString canaryDigest_;
    QVector<Event> events_;
    int sortColumn_ = -1;
    bool sortReverse_ = false;
    bool monitorRunning_ = false;
    bool hashRunning_ = false;
    std::atomic_bool monitorStop_{false};
    std::atomic_bool hashStop_{false};
    std::thread monitorThread_;
    std::thread hashThread_;
    std::mutex messageMutex_;
    std::queue<std::function<void()>> messages_;
    std::condition_variable messageSpaceCondition_;
    std::mutex waitMutex_;
    std::condition_variable waitCondition_;
};

int main(int argc, char *argv[])
{
    QApplication app(argc, argv);
    QCoreApplication::setOrganizationName(QStringLiteral("DriveMonitor"));
    QCoreApplication::setApplicationName(QStringLiteral("ITShield Drive Monitor"));

    DriveMonitorApp window;
    window.show();
    return app.exec();
}
