"use strict";

const words = {
  ru: {
    language: "Язык", theme: "Тема", themeAuto: "Авто", themeLight: "Светлая", themeDark: "Тёмная",
    sections: "Разделы панели", signInTitle: "Вход в панель", password: "Пароль администратора",
    signIn: "Войти", logout: "Выйти", loggedOut: "Вы вышли из панели.",
    loginDenied: "Проверьте пароль и попробуйте снова.", sessionExpired: "Сессия истекла. Войдите снова.",
    failed: "Не удалось выполнить действие. Попробуйте снова.", busy: "Слишком много запросов. Попробуйте позже.",
    loading: "Загрузка…", devices: "Устройства", groups: "Группы", registrations: "Заявки",
    phoneWireGuard: "Доступ с iPhone", phoneCreateQR: "Создать QR-код", phoneHideQR: "Скрыть QR-код",
    phonePanelAddress: "Панель по VPN", phoneQRAlt: "QR-код профиля WireGuard для iPhone",
    phoneAllowedIPs: "Разрешённые IP (Allowed IPs)",
    phoneEditRoutes: "В импортированном туннеле WireGuard откройте настройки узла, укажите эти адреса в поле «Разрешённые IP» и включите туннель заново.",
    phoneOpenLuCI: "Для доступа к роутеру в панели откройте «Устройства», нажмите «Управление» у нужного устройства, затем «Открыть LuCI в новой вкладке».",
    phoneImportQR: "В WireGuard на iPhone нажмите «+» → «Создать из QR-кода», отсканируйте код и включите туннель. Затем откройте адрес панели в Safari.",
    phoneQRPrivate: "QR-код содержит закрытый ключ. Отсканируйте его с этого экрана и не сохраняйте снимок.",
    phoneReady: "Создайте профиль WireGuard, чтобы открывать панель через сотовую сеть.",
    phoneManaged: "Профиль выпущен. Чтобы получить новый QR-код, сначала отзовите текущий доступ.",
    phoneOccupied: "Адрес для iPhone уже используется в другом профиле WireGuard.",
    phoneRevoke: "Отозвать доступ", phoneRevokePrompt: "Текущий профиль перестанет подключаться к панели.",
    phoneRevoked: "Доступ отозван.",
    wireguard_unavailable: "Административный туннель WireGuard недоступен.",
    wireguard_peer_exists: "Адрес для iPhone уже занят. Обновите состояние доступа.",
    wireguard_peer_unchanged: "Профиль остался без изменений. Обновите состояние доступа.",
    wireguard_change_from_phone: "Для выпуска или отзыва профиля откройте панель с другого устройства.",
    wireguard_busy: "WireGuard занят. Обновите состояние доступа и попробуйте снова.",
    export: "Скачать CSV", exportFailed: "Не удалось скачать CSV. Попробуйте снова.",
    search: "Поиск", searchHint: "MAC, имя или IP", group: "Группа", allGroups: "Все группы",
    ungrouped: "Без группы", state: "Состояние", allStates: "Все устройства",
    filterActive: "Активные", filterBlocked: "Заблокированные", active: "Активно", blocked: "Заблокировано",
    sort: "Сортировка", ascending: "По возрастанию", descending: "По убыванию",
    mac: "MAC", name: "Имя", address: "IP-адрес", availability: "Доступность", updated: "Обновлено",
    actions: "Действия", online: "В сети", offline: "Нет связи", unknown: "Не проверено",
    perPage: "На странице", previous: "Назад", next: "Далее", noDevices: "Устройства не найдены.",
    count: (start, end, total) => `${start}–${end} из ${total}`, emptyCount: "0 устройств",
    rename: "Переименовать", chooseGroup: "Назначить группу", delete: "Удалить", approve: "Одобрить",
    manage: "Управление", openLuCI: "Открыть LuCI в новой вкладке", sshCommand: "Команда SSH",
    copySSH: "Копировать", sshCopied: "Команда скопирована.", sshSelected: "Команда выделена для копирования.",
    sshHostKey: "При первом подключении сверьте отпечаток ключа SSH устройства.",
    managementUnavailable: "Удалённое управление устройством недоступно.", close: "Закрыть",
    luciProxy: "LuCI через контроллер", luciProxyInline: "Открыть в панели",
    luciProxyPrepareTab: "Подготовить новую вкладку", luciProxyOpenTab: "Открыть вкладку LuCI",
    luciProxyTabHint: "Выход из панели завершает сеанс LuCI в новой вкладке.",
    luciProxyExpired: "Срок ссылки истёк. Подготовьте новое подключение.",
    luciProxyFailed: "Не удалось открыть LuCI через контроллер.",
    webTerminal: "Веб-терминал", terminalPassword: "Пароль root на Netis", terminalConnect: "Подключиться",
    terminalConnecting: "Подключение к Netis…", terminalConnected: "Соединение установлено.",
    terminalHostKey: "Ключ SSH не совпадает с подтверждённым ключом роутера.",
    terminalAuth: "Netis отклонил пароль.", terminalConnection: "Не удалось подключиться к Netis.",
    terminalInvalid: "Не удалось обработать параметры соединения.", terminalClosed: "Соединение закрыто.",
    terminalInputLarge: "Вставьте текст меньшими частями.", terminalInputBusy: "Дождитесь отправки ввода.",
    terminalPasswordLength: "Введите пароль длиной от 1 до 1024 байт.",
    terminalCloseHint: "Shift+Esc закрывает терминал.",
    refresh: "Обновить", cancel: "Отмена", save: "Сохранить", createGroup: "Создать группу",
    renameDevice: "Переименовать устройство", renameGroup: "Переименовать группу",
    deleteGroup: "Удалить группу", approveRegistration: "Одобрить заявку",
    confirmDelete: name => `Удалить группу «${name}»?`,
    confirmApprove: mac => `Одобрить смену ключа устройства ${mac}?`,
    groupCreated: "Группа создана.", groupRenamed: "Группа переименована.", groupDeleted: "Группа удалена.",
    deviceRenamed: "Имя устройства сохранено.", groupAssigned: "Группа устройства обновлена.",
    approved: "Заявка одобрена. Новый ключ будет применён после обновления плана WireGuard на BPI.",
    discoveredDevices: "Допуск Netis", registrationChanges: "Смена ключей",
    noDiscoveries: "Заявок на допуск пока нет.", discoveryPending: "Новое устройство ожидает допуска",
    discoveryReplacement: "Переустановка. При допуске BPI заменит текущий ключ WireGuard.",
    allowDiscovery: "Разрешить", allowReplacement: "Разрешить замену",
    discoveryApproved: "Netis допущен и поднимет туннель автоматически.",
    discoveryReplaced: "Netis допущен с новым ключом и поднимет туннель автоматически.",
    discovery_not_found: "Срок действия заявки истёк или её уже обработали. Обновите список.",
    discovery_conflict: "Данные устройства изменились или ключ занят. Обновите список.",
    noGroups: "Групп пока нет.", noRegistrations: "Ожидающих заявок нет.",
    registrationToken: "Токен регистрации", rotateToken: "Заменить токен",
    rotateTokenNotice: "Старый токен перестанет действовать сразу. Новый токен покажется один раз.",
    newToken: "Новый токен", newTokenNotice: "Скопируйте токен перед закрытием окна.",
    tokenCopied: "Токен скопирован.", tokenSelected: "Токен выделен для копирования.",
    tokenRotateFailed: "Не удалось получить новый токен. Если связь прервалась, снова выполните замену.",
    tokenRotated: "Токен регистрации заменён",
    discoveryAuditApproved: "Новый Netis одобрен",
    discoveryAuditReplaced: "Netis допущен после переустановки",
    publicKey: "Публичный ключ", expires: "Срок действия", missingName: "Введите имя.",
    jobs: "Задания WireGuard", audit: "Журнал", selectPage: "Выбрать страницу",
    clearSelection: "Снять выбор", selectDevice: "Выбрать устройство",
    selectionCount: count => `Выбрано устройств: ${count}`,
    blockDevices: "Заблокировать", unblockDevices: "Разблокировать", deleteDevices: "Удалить устройства",
    deleteDevicePrompt: count => `Удалить выбранные устройства (${count})?`,
    refreshPlan: "Реестр обновлён. Примените новый план WireGuard на BPI.",
    refreshManagementPlan: "Реестр обновлён. Если синхронизация управления отключена, примените новый план WireGuard на BPI.",
    endpoint: "Адрес WireGuard", serverPublicKey: "Публичный ключ сервера", jobMode: "Порядок применения",
    jobSerial: "Последовательно", jobParallel: "Параллельно", queueJob: "Поставить в очередь",
    jobAll: "Все задания", jobActive: "В работе", jobFinished: "Завершённые", noJobs: "Заданий нет.",
    noAudit: "Действий за последние 30 дней нет.", jobCreated: "Задание добавлено в очередь.",
    jobDetail: "Цели", cancelPending: "Отменить ожидающие", jobCancelled: "Ожидающие цели отменены.",
    jobConflict: "Версия устройства изменилась. Обновите список устройств и повторите выбор.",
    jobState_pending: "Ожидает", jobState_issued: "Применяется", jobState_commit_offered: "Ждёт подтверждения",
    jobState_rollback_due: "Ждёт отката", jobState_confirmed: "Подтверждено", jobState_rolled_back: "Откат",
    jobState_cancelled: "Отменено", jobState_superseded: "Заменено",
    firmware: "Перепрошивка", firmwareImage: "Образ sysupgrade", firmwareMode: "Настройки устройства",
    firmwareKeep: "Сохранить", firmwareClean: "Чистая установка", firmwareStage: "Проверить образ",
    firmwareConfirm: "Подтверждаю запуск перепрошивки", firmwareConfirmClean: "Подтверждаю удаление настроек Netis",
    firmwareApply: "Прошить", firmwareDiscard: "Удалить загруженный образ",
    firmwareRelease: "Подтвердить завершение проверки", firmwareSelect: "Выберите Netis в разделе «Управление».",
    firmwareSize: "Выберите образ sysupgrade размером от 4 КиБ до 32 МиБ.",
    firmwareVerified: "Образ принят и проверен на Netis.", firmwareAccepted: "Netis принял команду. Проверьте устройство после перезагрузки.",
    firmwareDiscarded: "Подготовленный образ удалён.", firmwareReleased: "Операция закрыта.",
    firmwareReleasePrompt: "Проверьте Netis и его версию прошивки перед закрытием операции.",
    firmwareState_verified: "Образ проверен", firmwareState_accepted: "Команда принята",
    firmwareState_uncertain: "Требуется проверка Netis", firmwareState_applying: "Команда отправляется",
    firmwareState_staging: "Образ загружается", firmwareState_discarding: "Образ удаляется",
    invalid_firmware_request: "Проверьте образ, контрольную сумму и данные Netis.",
    firmware_hash_mismatch: "SHA-256 образа не совпала с указанной.",
    firmware_model_mismatch: "Образ не подходит для Netis NX31.",
    firmware_confirmation_required: "Отметьте требуемые подтверждения.",
    firmware_busy: "Дождитесь завершения текущей операции.",
    firmware_changed: "Состояние операции изменилось. Обновите страницу прошивки.",
    firmware_unavailable: "Netis недоступен для этой операции. Проверьте подключение и пакет NX-Agent.",
    firmware_command_denied: "Netis не принял команду по SSH. Проверьте доступ и ключ устройства.",
    firmware_result_uncertain: "Нет подтверждения от Netis. Проверьте устройство перед повторной попыткой.",
  },
  en: {
    language: "Language", theme: "Theme", themeAuto: "Auto", themeLight: "Light", themeDark: "Dark",
    sections: "Panel sections", signInTitle: "Sign in", password: "Administrator password",
    signIn: "Sign in", logout: "Sign out", loggedOut: "You are signed out.",
    loginDenied: "Check your password and try again.", sessionExpired: "Your session expired. Sign in again.",
    failed: "The action failed. Try again.", busy: "Too many requests. Try again later.",
    loading: "Loading…", devices: "Devices", groups: "Groups", registrations: "Requests",
    phoneWireGuard: "iPhone access", phoneCreateQR: "Create QR code", phoneHideQR: "Hide QR code",
    phonePanelAddress: "Panel over VPN", phoneQRAlt: "QR code for the iPhone WireGuard profile",
    phoneAllowedIPs: "Allowed IPs",
    phoneEditRoutes: "In your imported WireGuard tunnel, open the peer settings, enter these addresses in Allowed IPs, then turn the tunnel off and back on.",
    phoneOpenLuCI: "To reach a router from the panel, go to Devices, select Manage on the device, then select Open LuCI in a new tab.",
    phoneImportQR: "In WireGuard on your iPhone, tap +, select Create from QR code, scan the code, and turn on the tunnel. Then open the panel address in Safari.",
    phoneQRPrivate: "The QR code contains a private key. Scan it from this screen and avoid saving a screenshot.",
    phoneReady: "Create a WireGuard profile to open the panel over a cellular connection.",
    phoneManaged: "A profile has been issued. Revoke its access before creating another QR code.",
    phoneOccupied: "The iPhone address is already in use by another WireGuard profile.",
    phoneRevoke: "Revoke access", phoneRevokePrompt: "The current profile will lose access to the panel.",
    phoneRevoked: "Access revoked.",
    wireguard_unavailable: "The administrative WireGuard tunnel is unavailable.",
    wireguard_peer_exists: "The iPhone address is already in use. Refresh the access status.",
    wireguard_peer_unchanged: "The profile is unchanged. Refresh the access status.",
    wireguard_change_from_phone: "Open the panel on another device to issue or revoke this profile.",
    wireguard_busy: "WireGuard is busy. Refresh the access status and try again.",
    export: "Download CSV", exportFailed: "The CSV download failed. Try again.",
    search: "Search", searchHint: "MAC, name, or IP", group: "Group", allGroups: "All groups",
    ungrouped: "Ungrouped", state: "State", allStates: "All devices",
    filterActive: "Active", filterBlocked: "Blocked", active: "Active", blocked: "Blocked",
    sort: "Sort by", ascending: "Ascending", descending: "Descending",
    mac: "MAC", name: "Name", address: "IP address", availability: "Availability", updated: "Updated",
    actions: "Actions", online: "Online", offline: "Offline", unknown: "Unchecked",
    perPage: "Per page", previous: "Previous", next: "Next", noDevices: "No devices found.",
    count: (start, end, total) => `${start}–${end} of ${total}`, emptyCount: "0 devices",
    rename: "Rename", chooseGroup: "Assign group", delete: "Delete", approve: "Approve",
    manage: "Manage", openLuCI: "Open LuCI in a new tab", sshCommand: "SSH command",
    copySSH: "Copy", sshCopied: "Command copied.", sshSelected: "Command selected for copying.",
    sshHostKey: "Verify the device’s SSH key fingerprint when you first connect.",
    managementUnavailable: "Remote management is unavailable for this device.", close: "Close",
    luciProxy: "LuCI through the controller", luciProxyInline: "Open in panel",
    luciProxyPrepareTab: "Prepare a new tab", luciProxyOpenTab: "Open LuCI tab",
    luciProxyTabHint: "Signing out of the panel ends the LuCI session in the new tab.",
    luciProxyExpired: "The link expired. Prepare a new connection.",
    luciProxyFailed: "Could not open LuCI through the controller.",
    webTerminal: "Web terminal", terminalPassword: "Netis root password", terminalConnect: "Connect",
    terminalConnecting: "Connecting to Netis…", terminalConnected: "Connected.",
    terminalHostKey: "The SSH key does not match the confirmed router key.",
    terminalAuth: "Netis rejected the password.", terminalConnection: "Could not connect to Netis.",
    terminalInvalid: "Could not process the connection settings.", terminalClosed: "Connection closed.",
    terminalInputLarge: "Paste the text in smaller parts.", terminalInputBusy: "Wait for the input to finish sending.",
    terminalPasswordLength: "Enter a password between 1 and 1024 bytes.",
    terminalCloseHint: "Press Shift+Esc to close the terminal.",
    refresh: "Refresh", cancel: "Cancel", save: "Save", createGroup: "Create group",
    renameDevice: "Rename device", renameGroup: "Rename group",
    deleteGroup: "Delete group", approveRegistration: "Approve request",
    confirmDelete: name => `Delete the group “${name}”?`,
    confirmApprove: mac => `Approve the key change for ${mac}?`,
    groupCreated: "Group created.", groupRenamed: "Group renamed.", groupDeleted: "Group deleted.",
    deviceRenamed: "Device name saved.", groupAssigned: "Device group updated.",
    approved: "Request approved. The new key takes effect after the WireGuard plan is updated on the BPI.",
    discoveredDevices: "Netis access", registrationChanges: "Key changes",
    noDiscoveries: "No access requests yet.", discoveryPending: "New device awaiting access",
    discoveryReplacement: "Reinstallation. Allowing access replaces the current WireGuard key.",
    allowDiscovery: "Allow", allowReplacement: "Allow replacement",
    discoveryApproved: "Netis has been allowed and will bring up the tunnel automatically.",
    discoveryReplaced: "Netis has been allowed with its new key and will bring up the tunnel automatically.",
    discovery_not_found: "The request expired or was already processed. Refresh the list.",
    discovery_conflict: "The device changed or the key is in use. Refresh the list.",
    noGroups: "There are no groups yet.", noRegistrations: "There are no pending requests.",
    registrationToken: "Registration token", rotateToken: "Replace token",
    rotateTokenNotice: "The old token stops working immediately. The new token is shown once.",
    newToken: "New token", newTokenNotice: "Copy the token before closing this window.",
    tokenCopied: "Token copied.", tokenSelected: "Token selected for copying.",
    tokenRotateFailed: "Could not retrieve the new token. If the connection dropped, replace the token again.",
    tokenRotated: "Registration token replaced",
    discoveryAuditApproved: "New Netis approved",
    discoveryAuditReplaced: "Netis allowed after reinstallation",
    publicKey: "Public key", expires: "Expires", missingName: "Enter a name.",
    jobs: "WireGuard jobs", audit: "Audit log", selectPage: "Select page",
    clearSelection: "Clear selection", selectDevice: "Select device",
    selectionCount: count => `Selected devices: ${count}`,
    blockDevices: "Block", unblockDevices: "Unblock", deleteDevices: "Delete devices",
    deleteDevicePrompt: count => `Delete the selected devices (${count})?`,
    refreshPlan: "Registry updated. Apply the new WireGuard plan on the BPI.",
    refreshManagementPlan: "Registry updated. If management sync is disabled, apply the new WireGuard plan on the BPI.",
    endpoint: "WireGuard endpoint", serverPublicKey: "Server public key", jobMode: "Apply order",
    jobSerial: "Serial", jobParallel: "Parallel", queueJob: "Enqueue",
    jobAll: "All jobs", jobActive: "In progress", jobFinished: "Finished", noJobs: "No jobs.",
    noAudit: "No actions in the last 30 days.", jobCreated: "Job added to the queue.",
    jobDetail: "Targets", cancelPending: "Cancel pending", jobCancelled: "Pending targets cancelled.",
    jobConflict: "The device version changed. Refresh the device list and select it again.",
    jobState_pending: "Pending", jobState_issued: "Applying", jobState_commit_offered: "Awaiting confirmation",
    jobState_rollback_due: "Awaiting rollback", jobState_confirmed: "Confirmed", jobState_rolled_back: "Rolled back",
    jobState_cancelled: "Cancelled", jobState_superseded: "Superseded",
    firmware: "Firmware upgrade", firmwareImage: "Sysupgrade image", firmwareMode: "Device settings",
    firmwareKeep: "Keep settings", firmwareClean: "Clean install", firmwareStage: "Verify image",
    firmwareConfirm: "I confirm the firmware upgrade", firmwareConfirmClean: "I confirm that Netis settings will be erased",
    firmwareApply: "Upgrade", firmwareDiscard: "Remove uploaded image",
    firmwareRelease: "Confirm verification is complete", firmwareSelect: "Select a Netis device in Manage.",
    firmwareSize: "Select a sysupgrade image between 4 KiB and 32 MiB.",
    firmwareVerified: "Netis accepted and verified the image.", firmwareAccepted: "Netis accepted the command. Verify it after reboot.",
    firmwareDiscarded: "The staged image was removed.", firmwareReleased: "The operation was closed.",
    firmwareReleasePrompt: "Check the Netis device and its firmware version before closing this operation.",
    firmwareState_verified: "Image verified", firmwareState_accepted: "Command accepted",
    firmwareState_uncertain: "Netis must be checked", firmwareState_applying: "Sending command",
    firmwareState_staging: "Uploading image", firmwareState_discarding: "Removing image",
    invalid_firmware_request: "Check the image, checksum and Netis credentials.",
    firmware_hash_mismatch: "The image SHA-256 does not match.",
    firmware_model_mismatch: "The image is incompatible with Netis NX31.",
    firmware_confirmation_required: "Complete the required confirmations.",
    firmware_busy: "Wait for the current operation to finish.",
    firmware_changed: "The operation state changed. Refresh the firmware page.",
    firmware_unavailable: "Netis is unavailable for this operation. Check the connection and NX-Agent package.",
    firmware_command_denied: "Netis rejected the SSH command. Check access and the device key.",
    firmware_result_uncertain: "Netis did not send a receipt. Check the device before retrying.",
  },
};

const $ = id => document.getElementById(id);
const nav = [...document.querySelectorAll("[data-view]")];
const sortButtons = [...document.querySelectorAll("[data-sort]")];
const pageSizes = [25, 50, 100, 500];
const viewNames = ["devices", "groups", "registrations", "jobs", "admin-wireguard", "firmware", "audit"];
const adminWireGuardPath = "/api/admin-wireguard";
const operationsPageSize = 25;
const discoveryRefreshInterval = 10_000;
const statuses = ["online", "offline", "unknown"];
const availabilityNodes = new Map();
const state = {
  session: null,
  view: "devices",
  groups: [],
  devices: [],
  discoveries: [],
  discoveryApprovals: new Set(),
  discoveryTimer: 0,
  registrations: [],
  tokenRotation: null,
  selection: new Map(),
  jobs: { items: [], total: 0, offset: 0 },
  audit: { items: [], total: 0, offset: 0 },
  jobDetail: null,
  jobCreating: false,
  lastJobRequest: null,
  firmwareTarget: null,
  firmwareOperation: null,
  firmwareBusy: false,
  adminWireGuard: null,
  wireGuardQR: null,
  wireGuardIssue: null,
  availability: new Map(),
  total: 0,
  filters: { q: "", group: "", state: "all", sort: "mac", direction: "asc", page: 1, page_size: 25 },
  loads: new Map(),
  nextProbe: 0,
  probe: null,
  probeTimer: 0,
  filterTimer: 0,
  expiryTimer: 0,
  dialog: null,
  management: null,
  luciProxy: null,
  terminal: null,
};

function preference(key, choices, fallback) {
  try {
    const saved = localStorage.getItem("nx-panel." + key);
    return choices.includes(saved) ? saved : fallback;
  } catch {
    return fallback;
  }
}

function savePreference(key, value) {
  try {
    localStorage.setItem("nx-panel." + key, value);
  } catch {
    // The preference still applies for this page when storage is disabled.
  }
}

let language = preference("language", Object.keys(words), "ru");
const t = key => words[language][key];

function element(tag, text, classes) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (classes) node.className = classes;
  return node;
}

function setMessage(id, key = "", kind = "") {
  const node = $(id);
  node.dataset.message = key;
  node.textContent = key ? t(key) : "";
  node.hidden = !key;
  node.classList.toggle("error", kind === "error");
}

function number(value) {
  return new Intl.NumberFormat(language).format(value);
}

function date(value) {
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime()) || !value) return "—";
  return new Intl.DateTimeFormat(language, { dateStyle: "short", timeStyle: "short" }).format(parsed);
}

function localize() {
  document.documentElement.lang = language;
  document.querySelectorAll("[data-i18n]").forEach(node => {
    node.textContent = t(node.dataset.i18n);
  });
  document.querySelectorAll("[data-aria-i18n]").forEach(node => {
    node.setAttribute("aria-label", t(node.dataset.ariaI18n));
  });
  document.querySelectorAll("[data-placeholder-i18n]").forEach(node => {
    node.placeholder = t(node.dataset.placeholderI18n);
  });
  document.querySelectorAll("[data-alt-i18n]").forEach(node => {
    node.alt = t(node.dataset.altI18n);
  });
  document.querySelectorAll("[data-message]").forEach(node => {
    if (node.dataset.message) node.textContent = t(node.dataset.message);
  });
  renderGroupOptions();
  renderDevices();
  renderGroups();
  renderDiscoveries();
  renderRegistrations();
  renderJobs();
  renderFirmware();
  renderAudit();
}

class APIError extends Error {
  constructor(status, code) {
    super("API request failed");
    this.status = status;
    this.code = code;
  }
}

function errorKey(error) {
  if ((error.code === "invalid_firmware_request" || error.code?.startsWith("firmware_") ||
      error.code?.startsWith("wireguard_") || error.code?.startsWith("discovery_")) &&
      Object.hasOwn(words[language], error.code)) return error.code;
  return error.status === 429 ? "busy" : "failed";
}

async function api(path, { method = "GET", body, signal, publicRequest = false, raw, keepalive = false } = {}) {
  const session = state.session;
  if (!publicRequest && !session) throw new APIError(401);
  const headers = new Headers({ Accept: raw || "application/json" });
  const multipart = body instanceof FormData;
  if (body !== undefined && !multipart) headers.set("Content-Type", "application/json");
  if (method !== "GET" && !publicRequest) headers.set("X-NX-CSRF", session.csrf);
  const response = await fetch(path, {
    method, headers, signal, keepalive, cache: "no-store", credentials: "same-origin",
    body: body === undefined || multipart ? body : JSON.stringify(body),
  });
  if (!response.ok) {
    if (response.status === 401 && !publicRequest && state.session === session) endSession("sessionExpired");
    const detail = await response.json().catch(() => null);
    throw new APIError(response.status, typeof detail?.error === "string" ? detail.error : undefined);
  }
  if (raw) return response.blob();
  return response.status === 204 ? null : response.json();
}

function loginBusy(busy) {
  $("password").disabled = busy;
  $("login-submit").disabled = busy;
  $("login-form").setAttribute("aria-busy", String(busy));
}

function stopProbe() {
  clearTimeout(state.probeTimer);
  state.probeTimer = 0;
  state.probe?.abort();
  state.probe = null;
}

function endSession(message) {
  state.session = null;
  clearTimeout(state.expiryTimer);
  clearTimeout(state.filterTimer);
  clearTimeout(state.discoveryTimer);
  state.discoveryApprovals.clear();
  stopProbe();
  for (const controller of state.loads.values()) controller.abort();
  state.loads.clear();
  if ($("action-dialog").open) $("action-dialog").close();
  state.dialog = null;
  clearRegistrationToken();
  if ($("registration-token-dialog").open) $("registration-token-dialog").close();
  closeTerminal();
  closeLuciProxy();
  clearManagement();
  if ($("management-dialog").open) $("management-dialog").close();
  state.devices = [];
  state.groups = [];
  state.discoveries = [];
  renderDiscoveries();
  state.registrations = [];
  state.selection.clear();
  state.jobs = { items: [], total: 0, offset: 0 };
  state.audit = { items: [], total: 0, offset: 0 };
  state.jobDetail = null;
  state.jobCreating = false;
  state.lastJobRequest = null;
  state.firmwareTarget = null;
  state.firmwareOperation = null;
  state.firmwareBusy = false;
  state.adminWireGuard = null;
  state.wireGuardIssue = null;
  hideWireGuardQR();
  renderAdminWireGuard();
  setMessage("admin-wireguard-message");
  $("firmware-stage").reset();
  $("firmware-apply").reset();
  $("job-form").reset();
  $("job-filter").value = "all";
  state.availability.clear();
  state.total = 0;
  state.filters.q = "";
  state.filters.group = "";
  state.filters.state = "all";
  state.filters.page = 1;
  $("search").value = "";
  $("state-filter").value = "all";
  $("workspace").hidden = true;
  $("logout").hidden = true;
  $("login").hidden = false;
  $("password").value = "";
  setMessage("notice");
  setMessage("login-message", message);
  loginBusy(false);
  renderGroupOptions();
  renderDevices();
  renderGroups();
  renderRegistrations();
  renderJobs();
  renderFirmware();
  renderAudit();
  $("password").focus();
}

function updateSession(session, payload) {
  if (state.session !== session) return false;
  const expires = Date.parse(payload?.expires_at);
  if (typeof payload?.csrf_token !== "string" || !payload.csrf_token || !Number.isFinite(expires)) {
    throw new Error("Invalid session response");
  }
  session.csrf = payload.csrf_token;
  session.expires = expires;
  clearTimeout(state.expiryTimer);
  function checkExpiry() {
    if (state.session !== session) return;
    const remaining = session.expires - Date.now();
    if (remaining <= 0) {
      endSession("sessionExpired");
    } else {
      state.expiryTimer = setTimeout(checkExpiry, Math.min(remaining, 2_147_483_647));
    }
  }
  checkExpiry();
  return state.session === session;
}

function startSession(payload) {
  const session = { csrf: "", expires: 0, lastActivity: performance.now(), activityPending: false };
  state.session = session;
  if (!updateSession(session, payload)) return;
  state.nextProbe = 0;
  $("login").hidden = true;
  $("workspace").hidden = false;
  $("logout").hidden = false;
  $("password").value = "";
  setMessage("login-message");
  showView("devices");
  loadGroups();
  scheduleDiscoveryRefresh(0);
}

async function restoreSession() {
  loginBusy(true);
  try {
    startSession(await api("/api/session", { publicRequest: true }));
  } catch (error) {
    endSession(error.status === 401 ? "" : errorKey(error));
  } finally {
    loginBusy(false);
  }
}

function reportActivity(event) {
  const session = state.session;
  const target = event.target;
  if (!session || session.activityPending || !event.isTrusted || document.hidden ||
      !(target instanceof Element) || target.closest("#logout")) return;
  if (event.type === "keydown" &&
      (event.repeat || event.isComposing || ["Shift", "Control", "Alt", "Meta"].includes(event.key))) return;
  if (event.type === "pointerdown" && (!event.isPrimary || event.button !== 0)) return;
  const now = performance.now();
  if (now - session.lastActivity < 45_000) return;
  session.lastActivity = now;
  session.activityPending = true;
  api("/api/session/activity", { method: "POST", body: {} })
    .then(payload => {
      if (state.session !== session) return;
      if (payload?.csrf_token && payload?.expires_at) {
        updateSession(session, payload);
      } else {
        return api("/api/session").then(refreshed => updateSession(session, refreshed));
      }
    })
    .catch(() => {
      // A failed activity ping never extends the browser's idle deadline.
    })
    .finally(() => { session.activityPending = false; });
}

async function load(kind, path, apply, quiet = false) {
  const session = state.session;
  if (!session) return;
  state.loads.get(kind)?.abort();
  const controller = new AbortController();
  state.loads.set(kind, controller);
  if (!quiet) setMessage(kind + "-message", "loading");
  try {
    const response = await api(path, { signal: controller.signal });
    if (state.session !== session || controller.signal.aborted) return;
    setMessage(kind + "-message");
    apply(response);
  } catch (error) {
    if (!quiet && state.session === session && !controller.signal.aborted) {
      setMessage(kind + "-message", errorKey(error), "error");
    }
  } finally {
    if (state.loads.get(kind) === controller) state.loads.delete(kind);
  }
}

function query(withPage = true) {
  const filter = state.filters;
  const params = new URLSearchParams({
    q: filter.q, group: filter.group, state: filter.state, sort: filter.sort, direction: filter.direction,
  });
  if (withPage) {
    params.set("page", filter.page);
    params.set("page_size", filter.page_size);
  }
  return params.toString();
}

function loadDevices() {
  stopProbe();
  return load("devices", "/api/devices?" + query(), payload => {
    if (!Array.isArray(payload?.devices) || !Number.isSafeInteger(payload.total) || payload.total < 0 ||
        !Number.isSafeInteger(payload.page) || payload.page < 1 || !pageSizes.includes(payload.page_size)) {
      throw new Error("Invalid device response");
    }
    state.devices = payload.devices;
    state.total = payload.total;
    state.filters.page = payload.page;
    state.filters.page_size = payload.page_size;
    renderDevices();
    if (!state.devices.length) setMessage("devices-message", "noDevices");
    scheduleProbe();
  });
}

function loadGroups() {
  return load("groups", "/api/groups", payload => {
    if (payload !== null && !Array.isArray(payload)) throw new Error("Invalid group response");
    state.groups = (payload || []).filter(group => Number.isSafeInteger(group.id) && group.id > 0);
    const selected = state.filters.group;
    if (selected !== "" && selected !== "0" && !state.groups.some(group => String(group.id) === selected)) {
      state.filters.group = "";
      state.filters.page = 1;
    }
    renderGroupOptions();
    renderGroups();
    if (!state.groups.length) setMessage("groups-message", "noGroups");
  });
}

function loadRegistrations() {
  return load("registrations", "/api/registrations", payload => {
    if (payload !== null && !Array.isArray(payload)) throw new Error("Invalid request response");
    state.registrations = payload || [];
    renderRegistrations();
    if (!state.registrations.length) setMessage("registrations-message", "noRegistrations");
  });
}

function loadDiscoveries(quiet = false) {
  return load("discoveries", "/api/discoveries", payload => {
    if (!Array.isArray(payload)) throw new Error("Invalid discovery response");
    if (JSON.stringify(payload) !== JSON.stringify(state.discoveries)) {
      state.discoveries = payload;
      renderDiscoveries();
    }
    if (!payload.length) setMessage("discoveries-message", "noDiscoveries");
  }, quiet);
}

function scheduleDiscoveryRefresh(delay = discoveryRefreshInterval) {
  clearTimeout(state.discoveryTimer);
  const session = state.session;
  if (!session || document.hidden) return;
  state.discoveryTimer = setTimeout(async () => {
    if (state.session !== session || document.hidden) return;
    if (!state.loads.has("discoveries") && !state.discoveryApprovals.size) await loadDiscoveries(true);
    if (state.session === session) scheduleDiscoveryRefresh();
  }, delay);
}

function refreshRegistrationRequests() {
  return Promise.all([loadDiscoveries(), loadRegistrations()]);
}

function clearRegistrationToken() {
  state.tokenRotation?.abort();
  state.tokenRotation = null;
  $("registration-token-value").value = "";
  $("registration-token-notice").hidden = false;
  $("registration-token-result").hidden = true;
  $("submit-registration-token").hidden = false;
  $("copy-registration-token").hidden = true;
  $("submit-registration-token").disabled = false;
  $("close-registration-token").disabled = false;
  setMessage("registration-token-message");
}

async function rotateRegistrationToken(event) {
  event.preventDefault();
  const dialog = $("registration-token-dialog");
  if (!state.session || !dialog.open || state.tokenRotation || !$("registration-token-result").hidden) return;
  const rotation = new AbortController();
  state.tokenRotation = rotation;
  $("submit-registration-token").disabled = true;
  $("close-registration-token").disabled = true;
  setMessage("registration-token-message", "loading");
  try {
    const result = await api("/api/registrations/token/rotate", { method: "POST", body: { confirm: true }, signal: rotation.signal });
    if (state.tokenRotation !== rotation || !dialog.open) return;
    if (typeof result?.token !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(result.token)) {
      throw new Error("Invalid registration token response");
    }
    $("registration-token-value").value = result.token;
    $("registration-token-notice").hidden = true;
    $("registration-token-result").hidden = false;
    $("submit-registration-token").hidden = true;
    $("copy-registration-token").hidden = false;
    setMessage("registration-token-message");
    $("copy-registration-token").focus();
  } catch {
    if (state.tokenRotation === rotation && dialog.open) setMessage("registration-token-message", "tokenRotateFailed", "error");
  } finally {
    if (state.tokenRotation === rotation) {
      state.tokenRotation = null;
      $("submit-registration-token").disabled = false;
      $("close-registration-token").disabled = false;
    }
  }
}

async function copyRegistrationToken() {
  const field = $("registration-token-value");
  if (!field.value || !$("registration-token-dialog").open) return;
  try {
    await navigator.clipboard.writeText(field.value);
    if (field.value && $("registration-token-dialog").open) setMessage("registration-token-message", "tokenCopied");
  } catch {
    if (!field.value || !$("registration-token-dialog").open) return;
    field.focus();
    field.select();
    setMessage("registration-token-message", "tokenSelected");
  }
}

function showView(name) {
  if (state.view !== name || $("workspace").hidden) setMessage("notice");
  if (state.view === "admin-wireguard" && name !== state.view) hideWireGuardQR();
  state.view = name;
  for (const view of viewNames) $(view + "-view").hidden = view !== name;
  for (const button of nav) {
    if (button.dataset.view === name) button.setAttribute("aria-current", "page");
    else button.removeAttribute("aria-current");
  }
  $(name + "-title").focus();
  if (name === "devices") {
    loadDevices();
  } else {
    stopProbe();
    clearTimeout(state.filterTimer);
    state.loads.get("devices")?.abort();
    if (name === "groups") loadGroups();
    if (name === "registrations") refreshRegistrationRequests();
    if (name === "jobs") loadJobs();
    if (name === "admin-wireguard") loadAdminWireGuard();
    if (name === "firmware") loadFirmware();
    if (name === "audit") loadAudit();
  }
}

function option(value, text) {
  const node = element("option", text);
  node.value = value;
  return node;
}

function groupOptions(select, filter) {
  const nodes = filter ? [option("", t("allGroups")), option("0", t("ungrouped"))] :
    [option("", t("ungrouped"))];
  for (const group of state.groups) nodes.push(option(String(group.id), group.name));
  select.replaceChildren(...nodes);
}

function renderGroupOptions() {
  const select = $("group-filter");
  groupOptions(select, true);
  select.value = state.filters.group;
  if (state.dialog?.field === "group" && !state.dialog.pending) {
    renderDialogGroups($("dialog-group").value);
  }
}

function renderDialogGroups(selected) {
  const select = $("dialog-group");
  const { value, groupName } = state.dialog;
  groupOptions(select, false);
  if (value != null && !state.groups.some(group => group.id === value)) {
    select.append(option(String(value), groupName || String(value)));
  }
  select.value = selected;
}

function button(key, action, styling = "secondary", subject = "") {
  const result = element("button", t(key), "button compact " + styling);
  result.type = "button";
  if (subject) result.setAttribute("aria-label", t(key) + " " + subject);
  result.addEventListener("click", () => action(result));
  return result;
}

function cell(label, content, styling) {
  const result = element("td", typeof content === "string" ? content : undefined, styling);
  result.setAttribute("role", "cell");
  result.dataset.label = t(label);
  if (content instanceof Node) result.append(content);
  return result;
}

function paintAvailability(mac, node) {
  const status = state.availability.get(mac) || "unknown";
  node.className = "pill availability " + status;
  node.textContent = t(status);
}

function deviceRow(device) {
  const row = element("tr");
  row.setAttribute("role", "row");
  const availability = element("span");
  paintAvailability(device.mac, availability);
  availabilityNodes.set(device.mac, availability);
  const status = device.blocked ? "blocked" : "active";
  const actions = element("div", undefined, "actions");
  const devicePath = "/api/devices/" + encodeURIComponent(device.mac);
  actions.append(
    button("rename", caller => openDialog({
      title: "renameDevice", field: "name", value: device.name, subject: device.mac, caller,
      path: devicePath + "/name", method: "PUT", success: "deviceRenamed", refresh: loadDevices,
    }), "secondary", device.mac),
    button("chooseGroup", caller => openDialog({
      title: "chooseGroup", field: "group", value: device.group_id, groupName: device.group_name,
      subject: device.mac, caller,
      path: devicePath + "/group", method: "PUT", success: "groupAssigned", refresh: loadDevices,
    }), "secondary", device.mac),
  );
  if (!device.blocked) {
    actions.append(button("manage", caller => openManagement(device.mac, caller), "secondary", device.mac));
  }
  const pick = element("label", undefined, "device-pick");
  const selected = element("input");
  selected.type = "checkbox";
  selected.checked = state.selection.has(device.mac);
  selected.setAttribute("aria-label", `${t("selectDevice")} ${device.mac}`);
  selected.addEventListener("change", () => {
    if (selected.checked) state.selection.set(device.mac, device.config_version);
    else state.selection.delete(device.mac);
    renderSelection();
  });
  pick.append(selected, element("span", device.mac || "—"));
  row.append(
    cell("mac", pick, "mono nowrap"),
    cell("name", device.name || "—"),
    cell("group", device.group_name || t("ungrouped")),
    cell("address", device.address || "—", "mono nowrap"),
    cell("availability", availability),
    cell("state", element("span", t(status), "pill " + status)),
    cell("updated", date(device.updated_at), "muted"),
    cell("actions", actions, "actions-cell"),
  );
  return row;
}

function renderOrder() {
  const { sort, direction } = state.filters;
  $("compact-sort").value = sort;
  const toggle = $("compact-direction");
  toggle.textContent = direction === "asc" ? "↑" : "↓";
  toggle.setAttribute("aria-label", direction === "asc" ? t("ascending") : t("descending"));
  toggle.title = toggle.getAttribute("aria-label");
  for (const item of sortButtons) {
    const header = item.closest("th");
    if (item.dataset.sort === sort) header.setAttribute("aria-sort", direction === "asc" ? "ascending" : "descending");
    else header.removeAttribute("aria-sort");
  }
}

function renderDevices() {
  const fragment = document.createDocumentFragment();
  availabilityNodes.clear();
  for (const device of state.devices) fragment.append(deviceRow(device));
  $("devices-body").replaceChildren(fragment);
  renderOrder();
  $("page-size").value = String(state.filters.page_size);
  const { page, page_size: size } = state.filters;
  $("prev").disabled = page <= 1;
  $("next").disabled = page * size >= state.total;
  const start = (page - 1) * size + 1;
  const end = Math.min(page * size, state.total);
  $("device-count").textContent = state.total && start <= end ?
    t("count")(number(start), number(end), number(state.total)) : t("emptyCount");
  renderSelection();
}

function renderSelection() {
  const size = state.selection.size;
  const label = t("selectionCount")(number(size));
  $("device-selection").textContent = label;
  $("job-selection").textContent = label;
  $("select-visible").disabled = !state.devices.length;
  for (const id of ["clear-selection", "bulk-block", "bulk-unblock", "bulk-delete"]) {
    $(id).disabled = size === 0;
  }
  $("job-submit").disabled = size === 0 || state.jobCreating;
}

function manageSelection(operation, caller) {
  if (!state.selection.size) return;
  const macs = [...state.selection.keys()];
  const removing = operation === "delete";
  const title = { block: "blockDevices", unblock: "unblockDevices", delete: "deleteDevices" }[operation];
  openDialog({
    title, caller, path: "/api/devices/bulk", method: "POST",
    confirm: removing ? "delete" : title,
    description: () => (removing ? t("deleteDevicePrompt") : t("selectionCount"))(number(macs.length)),
    body: { operation, macs, confirm_delete: removing },
    success: removing ? "refreshPlan" : "refreshManagementPlan",
    refresh: () => {
      state.selection.clear();
      renderSelection();
      return loadDevices();
    },
  });
}

function loadOperations(kind, endpoint, field, render, extra = {}) {
  const page = state[kind];
  const params = new URLSearchParams({ ...extra, limit: operationsPageSize, offset: page.offset });
  return load(kind, `${endpoint}?${params}`, response => {
    if (!Array.isArray(response?.[field]) || !Number.isSafeInteger(response.total) || response.total < 0 ||
        !Number.isSafeInteger(response.offset) || response.offset < 0) {
      throw new Error("Invalid operation list");
    }
    const lastOffset = response.total ? Math.floor((response.total - 1) / operationsPageSize) * operationsPageSize : 0;
    if (!response[field].length && page.offset > lastOffset) {
      page.offset = lastOffset;
      loadOperations(kind, endpoint, field, render, extra);
      return;
    }
    page.items = response[field];
    page.total = response.total;
    page.offset = response.offset;
    render();
  });
}

function renderOperationsPage(kind) {
  const { offset, total, items } = state[kind];
  $(kind + "-prev").disabled = offset === 0;
  $(kind + "-next").disabled = offset + operationsPageSize >= total;
  $(kind + "-count").textContent = items.length ?
    t("count")(number(offset + 1), number(Math.min(offset + items.length, total)), number(total)) : "";
}

function loadJobs() {
  return loadOperations("jobs", "/api/jobs", "jobs", renderJobs, { state: $("job-filter").value });
}

function loadAudit() {
  return loadOperations("audit", "/api/audit", "entries", renderAudit);
}

function jobState(value) {
  return t("jobState_" + value) || value;
}

function renderJobs() {
  const items = state.jobs.items.map(job => {
    const row = element("li");
    const details = element("div");
    const counts = Object.entries(job.states || {}).filter(([, count]) => count > 0)
      .map(([status, count]) => `${jobState(status)}: ${number(count)}`);
    details.append(element("strong", job.id), element("p", [t(job.mode === "serial" ? "jobSerial" : "jobParallel"),
      date(job.created_at), ...counts].join(" · "), "muted"));
    const actions = element("div", undefined, "actions");
    actions.append(button("jobDetail", () => openJob(job.id)));
    if (job.states?.pending > 0) actions.append(button("cancelPending", caller => cancelPending(job.id, caller)));
    row.append(details, actions);
    return row;
  });
  $("jobs-list").replaceChildren(...items);
  if (!items.length && !$("jobs-message").dataset.message) setMessage("jobs-message", "noJobs");
  renderOperationsPage("jobs");
  renderJobDetail();
}

function openJob(id) {
  state.jobDetail = null;
  renderJobDetail();
  return load("job-detail", "/api/jobs/" + encodeURIComponent(id), job => {
    if (job?.id !== id || !Array.isArray(job.targets)) throw new Error("Invalid job detail");
    state.jobDetail = job;
    renderJobDetail();
  });
}

function renderJobDetail() {
  const detail = $("job-detail");
  detail.replaceChildren();
  detail.hidden = !state.jobDetail;
  if (!state.jobDetail) return;
  const targets = element("ul");
  for (const target of state.jobDetail.targets) {
    targets.append(element("li", `${target.mac} · v${target.expected_version} · ${jobState(target.state)}`));
  }
  detail.append(element("h2", `${t("jobDetail")} · ${state.jobDetail.id}`), targets);
}

function cancelPending(id, caller) {
  openDialog({
    title: "cancelPending", confirm: "cancelPending", subject: id, caller,
    path: "/api/jobs/" + encodeURIComponent(id) + "/cancel", method: "POST", success: "jobCancelled",
    refresh: () => {
      if (state.jobDetail?.id === id) openJob(id);
      return loadJobs();
    },
  });
}

async function createJob(event) {
  event.preventDefault();
  const session = state.session;
  if (!session || state.jobCreating || !state.selection.size) return;
  const request = {
    mode: $("job-mode").value,
    payload: { endpoint: $("job-endpoint").value.trim(), server_public_key: $("job-public-key").value.trim() },
    targets: [...state.selection].map(([mac, expected_version]) => ({ mac, expected_version })),
  };
  const fingerprint = JSON.stringify(request);
  if (state.lastJobRequest?.fingerprint !== fingerprint) {
    state.lastJobRequest = { fingerprint, id: crypto.randomUUID() };
  }
  state.jobCreating = true;
  renderSelection();
  setMessage("notice");
  try {
    await api("/api/jobs", { method: "POST", body: { ...request, id: state.lastJobRequest.id } });
    if (state.session !== session) return;
    state.lastJobRequest = null;
    state.selection.clear();
    state.jobs.offset = 0;
    $("job-filter").value = "all";
    setMessage("notice", "jobCreated");
    renderDevices();
    await loadJobs();
  } catch (error) {
    if (state.session === session) setMessage("notice", error.status === 409 ? "jobConflict" : errorKey(error), "error");
  } finally {
    if (state.session === session) {
      state.jobCreating = false;
      renderSelection();
    }
  }
}

function renderAudit() {
  const actions = { wireguard_job_created: "queueJob", wireguard_job_cancelled: "cancelPending",
    devices_blocked: "blockDevices", devices_unblocked: "unblockDevices", devices_deleted: "deleteDevices",
    registration_token_rotated: "tokenRotated",
    discovery_approved: "discoveryAuditApproved", discovery_replaced: "discoveryAuditReplaced",
    firmware_stage_verified: "firmwareState_verified", firmware_apply_accepted: "firmwareState_accepted",
    firmware_result_uncertain: "firmwareState_uncertain", firmware_discarded: "firmwareDiscarded",
    firmware_review_confirmed: "firmwareReleased" };
  const items = state.audit.items.map(entry => {
    const row = element("li");
    const details = element("div");
    const macs = Array.isArray(entry.macs) ? entry.macs : [];
    const sample = macs.slice(0, 5).join(", ");
    const more = macs.length > 5 ? ` +${number(macs.length - 5)}` : "";
    details.append(element("strong", t(actions[entry.action]) || entry.action),
      element("p", [entry.subject, sample + more].filter(Boolean).join(" · "), "muted"));
    row.append(details, element("time", date(entry.created_at), "muted"));
    return row;
  });
  $("audit-list").replaceChildren(...items);
  if (!items.length && !$("audit-message").dataset.message) setMessage("audit-message", "noAudit");
  renderOperationsPage("audit");
}

function renderAdminWireGuard() {
  const status = state.adminWireGuard;
  const statusKeys = { ready: "phoneReady", managed: "phoneManaged", occupied: "phoneOccupied" };
  const phase = status?.available ? status.state : "unavailable";
  let message = status ? statusKeys[phase] || "wireguard_unavailable" : "";
  if (["ready", "managed"].includes(phase) && !status.can_change) message = "wireguard_change_from_phone";
  if (state.wireGuardQR && phase === "managed") message = "";
  setMessage("admin-wireguard-status", message);

  const canChange = status?.can_change === true;
  $("create-admin-wireguard").hidden = !canChange || phase !== "ready" || Boolean(state.wireGuardQR);
  $("revoke-admin-wireguard").hidden = !canChange || phase !== "managed";
  $("admin-wireguard-actions").hidden = $("create-admin-wireguard").hidden && $("revoke-admin-wireguard").hidden;
  for (const id of ["create-admin-wireguard", "revoke-admin-wireguard", "refresh-admin-wireguard"]) {
    $(id).disabled = Boolean(state.wireGuardIssue);
  }

  const allowedIPs = Array.isArray(status?.allowed_ips) ? status.allowed_ips : [];
  const showRoutes = (phase === "ready" || phase === "managed") && allowedIPs.length > 0;
  $("admin-wireguard-routes").hidden = !showRoutes;
  $("admin-wireguard-allowed-ips").textContent = showRoutes ? allowedIPs.join(", ") : "";
  $("admin-wireguard-edit").hidden = phase !== "managed";
  $("admin-wireguard-luci").hidden = !allowedIPs.includes("10.250.0.0/20");

  const address = $("admin-wireguard-panel-url");
  address.textContent = "";
  address.removeAttribute("href");
  $("admin-wireguard-address").hidden = true;
  if (!status?.available || typeof status.panel_url !== "string") return;
  try {
    const url = new URL(status.panel_url);
    if (url.protocol !== "https:" || url.username || url.password) return;
    address.href = url.href;
    address.textContent = url.href;
    $("admin-wireguard-address").hidden = false;
  } catch {
    // Keep an invalid address out of the panel.
  }
}

async function loadAdminWireGuard() {
  if (state.wireGuardIssue) return;
  state.adminWireGuard = null;
  renderAdminWireGuard();
  await load("admin-wireguard", adminWireGuardPath, status => {
    state.adminWireGuard = status;
    if (!status?.available || status.state !== "managed") hideWireGuardQR();
    renderAdminWireGuard();
  });
}

function hideWireGuardQR() {
  if (state.wireGuardIssue) state.wireGuardIssue.show = false;
  $("admin-wireguard-qr").hidden = true;
  $("admin-wireguard-image").removeAttribute("src");
  if (state.wireGuardQR) URL.revokeObjectURL(state.wireGuardQR);
  state.wireGuardQR = null;
}

async function issueAdminWireGuard() {
  const session = state.session;
  if (!session || state.wireGuardIssue || state.adminWireGuard?.state !== "ready" || !state.adminWireGuard.can_change) return;
  const issue = { show: true };
  state.wireGuardIssue = issue;
  renderAdminWireGuard();
  setMessage("admin-wireguard-message", "loading");
  let message = "";
  try {
    const png = await api(adminWireGuardPath, { method: "POST", raw: "image/png" });
    if (png.type !== "image/png" || !png.size) throw new Error("Invalid QR code response");
    if (state.session === session && issue.show && state.view === "admin-wireguard" && !document.hidden) {
      state.wireGuardQR = URL.createObjectURL(png);
      $("admin-wireguard-image").src = state.wireGuardQR;
      $("admin-wireguard-qr").hidden = false;
      $("hide-admin-wireguard").focus();
    }
  } catch (error) {
    message = errorKey(error);
  } finally {
    if (state.session === session && state.wireGuardIssue === issue) {
      state.wireGuardIssue = null;
      if (state.view === "admin-wireguard") {
        await loadAdminWireGuard();
        if (message && state.session === session) setMessage("admin-wireguard-message", message, "error");
      }
    }
  }
}

function revokeAdminWireGuard(caller) {
  if (state.adminWireGuard?.state !== "managed" || !state.adminWireGuard.can_change) return;
  openDialog({
    title: "phoneRevoke", confirm: "phoneRevoke", danger: true, caller,
    path: adminWireGuardPath, method: "DELETE", description: () => t("phoneRevokePrompt"),
    success: "phoneRevoked", refresh: () => {
      hideWireGuardQR();
      return loadAdminWireGuard();
    },
  });
}

function loadFirmware() {
  return load("firmware", "/api/firmware", payload => {
    if (!payload || !Object.hasOwn(payload, "operation") ||
        (payload.operation !== null && !/^[a-f0-9]{32}$/.test(payload.operation.id))) {
      throw new Error("Invalid firmware state");
    }
    state.firmwareOperation = payload.operation;
    renderFirmware();
  });
}

function renderFirmware() {
  const operation = state.firmwareOperation;
  const verified = operation?.state === "verified";
  const clean = operation?.mode === "clean";
  const target = $("firmware-target");
  target.textContent = state.firmwareTarget || t("firmwareSelect");
  target.hidden = !!operation;
  $("firmware-stage").hidden = !!operation || !state.firmwareTarget;
  $("firmware-apply").hidden = !verified;
  $("firmware-clean-field").hidden = !clean;
  $("firmware-confirm-clean").required = clean;
  const interrupted = ["staging", "applying", "discarding"].includes(operation?.state) &&
    Date.now() - Date.parse(operation.updated_at) >= 300000;
  $("firmware-release-field").hidden = !interrupted && !["accepted", "uncertain"].includes(operation?.state);
  for (const id of ["firmware-stage-button", "firmware-apply-button", "firmware-discard", "firmware-release"]) {
    $(id).disabled = state.firmwareBusy;
  }
  const details = $("firmware-operation");
  details.hidden = !operation;
  details.replaceChildren();
  if (!operation) return;
  details.append(element("strong", `${operation.mac} · ${t("firmwareState_" + operation.state) || operation.state}`),
    element("p", [t(clean ? "firmwareClean" : "firmwareKeep"), date(operation.created_at)].join(" · ")),
    element("p", operation.sha256, "mono"));
}

async function firmwareRequest(path, body, success) {
  const session = state.session;
  if (!session || state.firmwareBusy) return;
  state.firmwareBusy = true;
  renderFirmware();
  setMessage("notice");
  try {
    await api(path, { method: "POST", body });
    if (state.session !== session) return;
    setMessage("notice", success);
    await loadFirmware();
  } catch (error) {
    if (state.session === session) {
      setMessage("notice", errorKey(error), "error");
      await loadFirmware();
    }
  } finally {
    if (state.session === session) {
      state.firmwareBusy = false;
      renderFirmware();
    }
  }
}

function stageFirmware(event) {
  event.preventDefault();
  if (!state.firmwareTarget || state.firmwareOperation || state.firmwareBusy) return;
  const image = $("firmware-image").files[0];
  if (!image || image.size < 4096 || image.size > 33554432) {
    setMessage("notice", "firmwareSize", "error");
    return;
  }
  const data = new FormData();
  data.append("image", image);
  data.append("sha256", $("firmware-sha").value.trim().toLowerCase());
  data.append("mode", $("firmware-mode").value);
  data.append("password", $("firmware-stage-password").value);
  $("firmware-stage-password").value = "";
  firmwareRequest(`/api/devices/${encodeURIComponent(state.firmwareTarget)}/firmware/stage`, data, "firmwareVerified");
}

function finishFirmware(event, discard = false) {
  event.preventDefault();
  const operation = state.firmwareOperation;
  if (operation?.state !== "verified" || state.firmwareBusy) return;
  const field = $("firmware-apply-password");
  if (!field.reportValidity()) return;
  const password = field.value;
  field.value = "";
  const base = "/api/firmware/" + encodeURIComponent(operation.id);
  if (discard) {
    firmwareRequest(base + "/discard", { password }, "firmwareDiscarded");
    return;
  }
  const body = { password, sha256: operation.sha256, mode: operation.mode,
    confirm: $("firmware-confirm").checked, confirm_clean: $("firmware-confirm-clean").checked };
  $("firmware-apply").reset();
  firmwareRequest(base + "/apply", body, "firmwareAccepted");
}

function releaseFirmware(caller) {
  const operation = state.firmwareOperation;
  if (!operation || state.firmwareBusy) return;
  openDialog({
    title: "firmwareRelease", confirm: "firmwareRelease", caller,
    path: "/api/firmware/" + encodeURIComponent(operation.id) + "/release", method: "POST",
    body: { confirm: true }, description: () => t("firmwareReleasePrompt"),
    success: "firmwareReleased", refresh: loadFirmware,
  });
}

function renderGroups() {
  const items = state.groups.map(group => {
    const row = element("li");
    const actions = element("div", undefined, "actions");
    const path = "/api/groups/" + group.id;
    actions.append(
      button("rename", caller => openDialog({
        title: "renameGroup", field: "name", value: group.name, caller,
        path, method: "PUT", success: "groupRenamed", refresh: loadGroups,
      }), "secondary", group.name),
      button("delete", caller => openDialog({
        title: "deleteGroup", description: () => t("confirmDelete")(group.name), caller,
        confirm: "delete", path, method: "DELETE", success: "groupDeleted", refresh: loadGroups,
      }), "danger", group.name),
    );
    row.append(element("h3", group.name), actions);
    return row;
  });
  $("groups-list").replaceChildren(...items);
}

async function allowDiscovery(request, caller) {
  const session = state.session;
  const id = request.request_id;
  if (!session || state.discoveryApprovals.has(id)) return;
  state.discoveryApprovals.add(id);
  caller.disabled = true;
  setMessage("notice");
  try {
    await api("/api/discoveries/" + encodeURIComponent(id) + "/accept", {
      method: "POST", body: { replace_existing: request.replacement === true },
    });
    if (state.session !== session) return;
    setMessage("notice", request.replacement ? "discoveryReplaced" : "discoveryApproved");
    await loadDiscoveries();
  } catch (error) {
    if (state.session !== session) return;
    setMessage("notice", errorKey(error), "error");
    if (error.status === 404 || error.status === 409) await loadDiscoveries();
  } finally {
    if (state.session === session) {
      state.discoveryApprovals.delete(id);
      if (caller.isConnected) caller.disabled = false;
      else if (state.discoveries.some(item => item.request_id === id)) renderDiscoveries();
    }
  }
}

function renderDiscoveries() {
  const count = state.discoveries.length;
  $("registrations-nav").textContent = t("registrations") + (count ? " (" + number(count) + ")" : "");
  const items = state.discoveries.map(request => {
    const row = element("li");
    const main = element("div", undefined, "resource-main");
    main.append(
      element("h3", request.mac, "mono"),
      element("span", t(request.replacement ? "discoveryReplacement" : "discoveryPending"), "muted"),
      element("span", t("expires") + " " + date(request.expires_at), "muted"),
    );
    const approve = button(request.replacement ? "allowReplacement" : "allowDiscovery",
      caller => allowDiscovery(request, caller), request.replacement ? "danger" : "primary", request.mac);
    approve.disabled = state.discoveryApprovals.has(request.request_id);
    row.append(main, approve);
    return row;
  });
  $("discoveries-list").replaceChildren(...items);
}

function renderRegistrations() {
  const items = state.registrations.map(request => {
    const row = element("li");
    const main = element("div", undefined, "resource-main");
    main.append(
      element("h3", request.mac, "mono"),
      element("span", t("publicKey"), "muted"),
      element("span", request.public_key, "mono"),
      element("span", t("expires") + " " + date(request.expires_at), "muted"),
    );
    const approve = button("approve", caller => openDialog({
      title: "approveRegistration", description: () => t("confirmApprove")(request.mac), caller,
      confirm: "approve", path: "/api/registrations/" + encodeURIComponent(request.request_id) + "/approve",
      method: "POST", success: "approved", refresh: loadRegistrations,
    }), "primary", request.mac);
    row.append(main, approve);
    return row;
  });
  $("registrations-list").replaceChildren(...items);
}

function canProbe() {
  return state.session && state.view === "devices" && !document.hidden && state.devices.length > 0;
}

function scheduleProbe() {
  clearTimeout(state.probeTimer);
  if (!canProbe() || state.probe) return;
  state.probeTimer = setTimeout(probeAvailability, Math.max(0, state.nextProbe - performance.now()));
}

async function probeAvailability() {
  if (!canProbe() || state.probe) return;
  const session = state.session;
  const controller = new AbortController();
  state.probe = controller;
  state.nextProbe = performance.now() + 60_000;
  const macs = state.devices.map(device => device.mac);
  try {
    const payload = await api("/api/availability", {
      method: "POST", body: { macs }, signal: controller.signal,
    });
    if (state.session !== session || controller.signal.aborted || !canProbe()) return;
    for (const mac of macs) {
      const observed = payload?.status?.[mac];
      state.availability.set(mac, statuses.includes(observed) ? observed : "unknown");
      const node = availabilityNodes.get(mac);
      if (node) paintAvailability(mac, node);
    }
  } catch {
    if (state.session !== session || controller.signal.aborted) return;
    for (const mac of macs) {
      state.availability.delete(mac);
      const node = availabilityNodes.get(mac);
      if (node) paintAvailability(mac, node);
    }
  } finally {
    if (state.probe === controller) {
      state.probe = null;
      scheduleProbe();
    }
  }
}

function openDialog(config) {
  const dialog = $("action-dialog");
  if (dialog.open || !state.session) return;
  state.dialog = config;
  $("dialog-title").textContent = t(config.title);
  const description = $("dialog-description");
  description.textContent = config.description?.() || config.subject || "";
  description.hidden = !description.textContent;
  if (description.hidden) dialog.removeAttribute("aria-describedby");
  else dialog.setAttribute("aria-describedby", "dialog-description");
  $("dialog-text-field").hidden = config.field !== "name";
  $("dialog-name").required = config.field === "name";
  $("dialog-name").value = config.field === "name" ? config.value || "" : "";
  $("dialog-group-field").hidden = config.field !== "group";
  if (config.field === "group") {
    renderDialogGroups(config.value == null ? "" : String(config.value));
  }
  const submit = $("dialog-submit");
  submit.textContent = t(config.confirm || "save");
  const destructive = config.danger || config.confirm === "delete";
  submit.classList.toggle("danger", destructive);
  submit.classList.toggle("primary", !destructive);
  setMessage("dialog-error");
  dialog.showModal();
  const focus = config.field === "name" ? $("dialog-name") :
    config.field === "group" ? $("dialog-group") : $("dialog-cancel");
  focus.focus();
}

function validManagementAddress(address) {
  if (typeof address !== "string") return false;
  const match = /^10\.250\.(0|[1-9][0-9]?)\.(0|[1-9][0-9]{0,2})$/.exec(address);
  if (!match || match[0] !== address || Number(match[2]) > 255) return false;
  const offset = Number(match[1]) * 256 + Number(match[2]);
  return offset >= 2 && offset <= 4094;
}

function clearManagement() {
  state.management?.controller.abort();
  state.management = null;
  $("management-options").hidden = true;
  $("management-luci").removeAttribute("href");
  $("management-luci-proxy").hidden = true;
  $("management-terminal").hidden = true;
  $("management-firmware").hidden = true;
  $("management-command").value = "";
  setMessage("management-status");
  setMessage("management-copy-status");
}

async function openManagement(mac, caller) {
  const dialog = $("management-dialog");
  if (!state.session || dialog.open || $("action-dialog").open) return;
  clearManagement();
  const request = { controller: new AbortController(), caller, mac };
  state.management = request;
  $("management-device").textContent = mac;
  setMessage("management-status", "loading");
  dialog.showModal();
  try {
    const result = await api("/api/devices/" + encodeURIComponent(mac) + "/management",
      { signal: request.controller.signal });
    if (state.management !== request || !dialog.open) return;
    if (!validManagementAddress(result?.address)) throw new Error("Invalid device management address");
    $("management-luci").href = "https://" + result.address + "/cgi-bin/luci/";
    $("management-command").value = "ssh -o StrictHostKeyChecking=ask root@" + result.address;
    request.terminal = result.terminal === true;
    request.luciProxy = result.luci_proxy === true;
    request.firmware = result.firmware === true;
    $("management-luci-proxy").hidden = !request.luciProxy;
    $("management-terminal").hidden = !request.terminal;
    $("management-firmware").hidden = !request.firmware;
    $("management-options").hidden = false;
    setMessage("management-status");
  } catch (error) {
    if (state.management === request && dialog.open) {
      const message = error.status === 403 || error.status === 404 ? "managementUnavailable" : errorKey(error);
      setMessage("management-status", message, "error");
    }
  }
}

async function copyManagementCommand() {
  const request = state.management;
  const command = $("management-command");
  if (!request || !command.value) return;
  try {
    await navigator.clipboard.writeText(command.value);
    if (state.management === request) setMessage("management-copy-status", "sshCopied");
  } catch {
    if (state.management !== request || !$("management-dialog").open) return;
    command.focus();
    command.select();
    setMessage("management-copy-status", "sshSelected");
  }
}

function validLuciProxyID(id) {
  return typeof id === "string" && id.length === 27 && /^p[a-z2-7]{26}$/.test(id);
}

function luciProxyURL(reply) {
  if (!validLuciProxyID(reply?.id) || typeof reply.url !== "string" || !location.hostname.startsWith("panel.")) return null;
  const url = new URL(reply.url);
  const zone = location.hostname.slice("panel.".length);
  if (url.protocol !== "https:" || url.username || url.password || url.port !== location.port ||
      url.hostname !== reply.id + ".luci." + zone || url.pathname !== "/_nx/start" || url.search ||
      url.hash.length !== 44 || !/^#[A-Za-z0-9_-]{43}$/.test(url.hash)) return null;
  return url.href;
}

function revokeLuciProxy(session, id) {
  if (state.session === session && validLuciProxyID(id)) {
    api("/api/luci-proxy/" + id, { method: "DELETE", keepalive: true }).catch(() => {});
  }
}

function setLuciProxyBusy(busy) {
  $("luci-proxy-inline").disabled = busy;
  $("luci-proxy-prepare-tab").disabled = busy;
  $("luci-proxy-choices").setAttribute("aria-busy", String(busy));
}

function openLuciProxy() {
  const management = state.management;
  const dialog = $("luci-proxy-dialog");
  if (!management?.luciProxy || !state.session || location.protocol !== "https:" || dialog.open) return;
  state.luciProxy = { mac: management.mac, session: state.session };
  $("luci-proxy-device").textContent = management.mac;
  dialog.showModal();
}

function closeLuciProxy() {
  const active = state.luciProxy;
  state.luciProxy = null;
  clearTimeout(active?.timer);
  $("luci-proxy-frame").replaceChildren();
  $("luci-proxy-frame").hidden = true;
  $("luci-proxy-tab").hidden = true;
  $("luci-proxy-choices").hidden = false;
  setLuciProxyBusy(false);
  setMessage("luci-proxy-status");
  const dialog = $("luci-proxy-dialog");
  dialog.classList.remove("luci-proxy-embedded");
  if (dialog.open) dialog.close();
  if (active) revokeLuciProxy(active.session, active.id);
}

async function prepareLuciProxy(mode) {
  const active = state.luciProxy;
  const dialog = $("luci-proxy-dialog");
  if (!active || active.pending || active.id || !dialog.open || state.session !== active.session) return;
  active.pending = true;
  setLuciProxyBusy(true);
  setMessage("luci-proxy-status", "loading");
  try {
    const reply = await api("/api/devices/" + encodeURIComponent(active.mac) + "/luci-proxy", { method: "POST", body: {} });
    if (state.luciProxy !== active || !dialog.open) {
      revokeLuciProxy(active.session, reply?.id);
      return;
    }
    active.id = reply?.id;
    const url = luciProxyURL(reply);
    if (!url) throw new Error("Invalid LuCI proxy URL");
    setMessage("luci-proxy-status");
    $("luci-proxy-choices").hidden = true;
    if (mode === "tab") {
      active.url = url;
      $("luci-proxy-tab").hidden = false;
      $("luci-proxy-open-tab").focus();
      active.timer = setTimeout(() => {
        revokeLuciProxy(active.session, active.id);
        active.id = active.url = null;
        if (state.luciProxy !== active || !dialog.open) return;
        $("luci-proxy-tab").hidden = true;
        $("luci-proxy-choices").hidden = false;
        setMessage("luci-proxy-status", "luciProxyExpired", "error");
        $("luci-proxy-prepare-tab").focus();
      }, 30_000);
      return;
    }
    const holder = $("luci-proxy-frame");
    const frame = element("iframe");
    frame.title = t("luciProxy");
    frame.referrerPolicy = "no-referrer";
    frame.setAttribute("sandbox", "allow-forms allow-scripts allow-same-origin allow-modals");
    dialog.classList.add("luci-proxy-embedded");
    holder.hidden = false;
    holder.replaceChildren(frame);
    frame.contentWindow.location.replace(url);
  } catch (error) {
    revokeLuciProxy(active.session, active.id);
    active.id = null;
    if (state.luciProxy !== active || !dialog.open) return;
    $("luci-proxy-frame").replaceChildren();
    $("luci-proxy-frame").hidden = true;
    dialog.classList.remove("luci-proxy-embedded");
    $("luci-proxy-choices").hidden = false;
    const message = error.status === 403 || error.status === 404 ? "managementUnavailable" :
      error.status === 429 ? "busy" : "luciProxyFailed";
    setMessage("luci-proxy-status", message, "error");
  } finally {
    active.pending = false;
    if (state.luciProxy === active) setLuciProxyBusy(false);
  }
}

function openLuciProxyTab() {
  const active = state.luciProxy;
  if (!active?.url || active.session !== state.session || !$("luci-proxy-dialog").open) return;
  window.open(active.url, "_blank", "noopener,noreferrer");
  active.id = active.url = null;
  closeLuciProxy();
}

const terminalProtocol = "nx-terminal-v1";
const terminalEncoder = new TextEncoder();
const terminalCloseMessages = new Map([
  ["terminal_host_key", "terminalHostKey"],
  ["terminal_auth", "terminalAuth"],
  ["terminal_connection", "terminalConnection"],
  ["terminal_invalid", "terminalInvalid"],
  ["terminal_closed", "terminalClosed"],
]);
let terminalAssets;

function loadTerminalAssets() {
  if (!terminalAssets) {
    const style = element("link");
    style.rel = "stylesheet";
    style.href = "/vendor/xterm/xterm.css";
    const script = element("script");
    script.src = "/vendor/xterm/xterm.js";
    const fit = element("script");
    fit.src = "/vendor/xterm/addon-fit.js";
    const loaded = node => new Promise((resolve, reject) => {
      node.addEventListener("load", resolve, { once: true });
      node.addEventListener("error", reject, { once: true });
    });
    terminalAssets = Promise.all([loaded(style), loaded(script), loaded(fit)]).then(() => {
      if (typeof window.Terminal !== "function" || typeof window.FitAddon?.FitAddon !== "function") {
        throw new Error("Terminal unavailable");
      }
      return { Terminal: window.Terminal, FitAddon: window.FitAddon.FitAddon };
    }).catch(error => {
      style.remove();
      script.remove();
      fit.remove();
      terminalAssets = undefined;
      throw error;
    });
    document.head.append(style, script, fit);
  }
  return terminalAssets;
}

function terminalForm(enabled) {
  $("terminal-form").hidden = !enabled;
  $("terminal-password").disabled = !enabled;
  $("terminal-connect").disabled = !enabled;
  if (enabled) $("terminal-password").focus();
}

async function openTerminal() {
  const management = state.management;
  const dialog = $("terminal-dialog");
  if (!management?.terminal || !state.session || location.protocol !== "https:" || dialog.open) return;
  const active = { mac: management.mac, attempt: null };
  state.terminal = active;
  $("terminal-device").textContent = management.mac;
  setMessage("terminal-status", "loading");
  dialog.showModal();
  try {
    const assets = await loadTerminalAssets();
    if (state.terminal !== active || !dialog.open) return;
    active.assets = assets;
    setMessage("terminal-status");
    terminalForm(true);
  } catch {
    if (state.terminal === active && dialog.open) setMessage("terminal-status", "terminalConnection", "error");
  }
}

function disposeTerminal(active) {
  const attempt = active?.attempt;
  if (attempt) {
    active.attempt = null;
    attempt.wipePassword();
    attempt.controller.abort();
    clearTimeout(attempt.timeout);
    attempt.observer?.disconnect();
    const socket = attempt.socket;
    if (socket) {
      socket.onopen = socket.onmessage = socket.onclose = socket.onerror = null;
      if (socket.readyState < WebSocket.CLOSING) socket.close();
    }
    attempt.emulator?.dispose();
  }
  $("terminal-canvas").replaceChildren();
  $("terminal-screen").hidden = true;
  $("terminal-hint").hidden = true;
}

function closeTerminal() {
  const active = state.terminal;
  state.terminal = null;
  disposeTerminal(active);
  $("terminal-password").value = "";
  terminalForm(false);
  setMessage("terminal-status");
  if ($("terminal-dialog").open) $("terminal-dialog").close();
}

function terminalEnded(active, attempt, message, error = true) {
  if (state.terminal !== active || active.attempt !== attempt || !$("terminal-dialog").open) return;
  disposeTerminal(active);
  setMessage("terminal-status", message, error ? "error" : "");
  terminalForm(true);
}

function fitTerminal(attempt) {
  const proposal = attempt.fit.proposeDimensions();
  if (!proposal || !Number.isFinite(proposal.cols) || !Number.isFinite(proposal.rows)) return null;
  const cols = Math.max(2, Math.min(400, proposal.cols));
  const rows = Math.max(2, Math.min(200, proposal.rows));
  if (attempt.emulator.cols === cols && attempt.emulator.rows === rows) return null;
  attempt.emulator.resize(cols, rows);
  return { cols, rows };
}

function terminalSocket(active, attempt, ticket, authentication) {
  const emulator = attempt.emulator;
  const socket = new WebSocket("wss://" + location.host + "/api/terminal",
    [terminalProtocol, "ticket." + ticket]);
  socket.binaryType = "arraybuffer";
  attempt.socket = socket;
  let pendingOutput = 0;
  const transmit = data => {
    if (!attempt.ready || socket.readyState !== WebSocket.OPEN) return;
    if (data.length > 64 * 1024) {
      setMessage("terminal-status", "terminalInputLarge", "error");
      return;
    }
    if (socket.bufferedAmount + data.length > 128 * 1024) {
      setMessage("terminal-status", "terminalInputBusy", "error");
      return;
    }
    for (let offset = 0; offset < data.length; offset += 8192) {
      socket.send(data.subarray(offset, offset + 8192));
    }
    setMessage("terminal-status", "terminalConnected");
  };
  emulator.onData(data => transmit(terminalEncoder.encode(data)));
  emulator.onBinary(data => transmit(Uint8Array.from(data, c => c.charCodeAt(0))));
  attempt.observer = new ResizeObserver(() => {
    if (active.attempt !== attempt) return;
    const dimensions = fitTerminal(attempt);
    if (dimensions && attempt.ready && socket.readyState === WebSocket.OPEN) socket.send(JSON.stringify(dimensions));
  });
  attempt.observer.observe($("terminal-canvas"));
  socket.onopen = () => {
    if (socket.protocol !== terminalProtocol) {
      terminalEnded(active, attempt, "terminalConnection");
      return;
    }
    socket.send(authentication({ cols: emulator.cols, rows: emulator.rows }));
  };
  socket.onmessage = event => {
    if (typeof event.data === "string") {
      let payload;
      try {
        if (event.data.length <= 128) payload = JSON.parse(event.data);
      } catch {
        // The text channel only accepts the ready frame.
      }
      if (attempt.ready || payload?.state !== "ready") {
        terminalEnded(active, attempt, "terminalInvalid");
        return;
      }
      attempt.ready = true;
      clearTimeout(attempt.timeout);
      socket.send(JSON.stringify({ cols: emulator.cols, rows: emulator.rows }));
      setMessage("terminal-status", "terminalConnected");
      emulator.focus();
      return;
    }
    if (!attempt.ready || !(event.data instanceof ArrayBuffer)) {
      terminalEnded(active, attempt, "terminalInvalid");
      return;
    }
    pendingOutput += event.data.byteLength;
    if (pendingOutput > 2 * 1024 * 1024) {
      terminalEnded(active, attempt, "terminalConnection");
      return;
    }
    emulator.write(new Uint8Array(event.data), () => { pendingOutput -= event.data.byteLength; });
  };
  socket.onclose = event => {
    const message = terminalCloseMessages.get(event.reason) ||
      (event.code === 1000 ? "terminalClosed" : "terminalConnection");
    terminalEnded(active, attempt, message, message !== "terminalClosed");
  };
}

async function connectTerminal(event) {
  event.preventDefault();
  const active = state.terminal;
  if (!active?.assets || active.attempt || !state.session || !$("terminal-dialog").open) return;
  let password = $("terminal-password").value;
  $("terminal-password").value = "";
  const length = terminalEncoder.encode(password).length;
  if (length === 0 || length > 1024 || password.includes("\0")) {
    password = "";
    setMessage("terminal-status", "terminalPasswordLength", "error");
    terminalForm(true);
    return;
  }
  const attempt = { controller: new AbortController(), wipePassword: () => { password = ""; } };
  active.attempt = attempt;
  terminalForm(false);
  setMessage("terminal-status", "terminalConnecting");
  attempt.timeout = setTimeout(() => terminalEnded(active, attempt, "terminalConnection"), 25_000);
  try {
    const payload = await api("/api/devices/" + encodeURIComponent(active.mac) + "/terminal", {
      method: "POST", body: {}, signal: attempt.controller.signal,
    });
    if (state.terminal !== active || active.attempt !== attempt || !$("terminal-dialog").open) return;
    if (typeof payload?.ticket !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(payload.ticket)) {
      terminalEnded(active, attempt, "terminalInvalid");
      return;
    }
    $("terminal-screen").hidden = false;
    $("terminal-hint").hidden = false;
    const emulator = new active.assets.Terminal({
      fontFamily: "monospace", fontSize: 14, scrollback: 1000, screenReaderMode: true,
      theme: { background: "#101725", foreground: "#e5ecfb" }, logLevel: "off",
    });
    attempt.emulator = emulator;
    emulator.attachCustomKeyEventHandler(key => {
      if (key.type !== "keydown" || key.key !== "Escape" || !key.shiftKey) return true;
      $("terminal-dialog").close();
      return false;
    });
    emulator.parser.registerOscHandler(8, () => true);
    emulator.parser.registerOscHandler(52, () => true);
    attempt.fit = new active.assets.FitAddon();
    emulator.loadAddon(attempt.fit);
    emulator.open($("terminal-canvas"));
    fitTerminal(attempt);
    terminalSocket(active, attempt, payload.ticket, dimensions => {
      const message = JSON.stringify({ password, ...dimensions });
      attempt.wipePassword();
      return message;
    });
  } catch (error) {
    const message = error.status === 403 || error.status === 404 ? "managementUnavailable" :
      error.status === 429 ? "busy" : "terminalConnection";
    terminalEnded(active, attempt, message);
  } finally {
    if (!attempt.socket) attempt.wipePassword();
  }
}

async function dialogSubmit(event) {
  event.preventDefault();
  const config = state.dialog;
  const session = state.session;
  if (!config || !session || config.pending) return;
  let body = config.body || {};
  if (config.field === "name") {
    const name = $("dialog-name").value.trim();
    if (!name) {
      setMessage("dialog-error", "missingName", "error");
      $("dialog-name").focus();
      return;
    }
    body = { name };
  } else if (config.field === "group") {
    const value = $("dialog-group").value;
    body = { group_id: value === "" ? null : Number(value) };
  }
  config.pending = true;
  $("dialog-submit").disabled = true;
  $("dialog-cancel").disabled = true;
  setMessage("dialog-error");
  try {
    await api(config.path, { method: config.method, body: config.method === "DELETE" ? undefined : body });
    if (state.session !== session || state.dialog !== config) return;
    $("action-dialog").close();
    setMessage("notice", config.success);
    await config.refresh();
  } catch (error) {
    if (state.session === session && state.dialog === config) setMessage("dialog-error", errorKey(error), "error");
  } finally {
    config.pending = false;
    if (state.dialog === config) {
      $("dialog-submit").disabled = false;
      $("dialog-cancel").disabled = false;
    }
  }
}

async function downloadCSV() {
  const session = state.session;
  $("export").disabled = true;
  try {
    const blob = await api("/api/devices.csv?" + query(false), { raw: "text/csv" });
    if (state.session !== session) return;
    const href = URL.createObjectURL(blob);
    const download = element("a");
    download.href = href;
    download.download = "nx-devices.csv";
    document.body.append(download);
    download.click();
    download.remove();
    setTimeout(() => URL.revokeObjectURL(href), 1_000);
  } catch {
    if (state.session === session) setMessage("notice", "exportFailed", "error");
  } finally {
    $("export").disabled = false;
  }
}

function filterChanged() {
  clearTimeout(state.filterTimer);
  state.filters.page = 1;
  loadDevices();
}

function sortBy(key, toggle) {
  const filter = state.filters;
  filter.direction = filter.sort === key && toggle && filter.direction === "asc" ? "desc" : "asc";
  filter.sort = key;
  renderOrder();
  filterChanged();
}

$("language").value = language;
$("language").addEventListener("change", event => {
  language = event.target.value;
  savePreference("language", language);
  localize();
});
$("theme").value = preference("theme", ["auto", "light", "dark"], "auto");
document.documentElement.dataset.theme = $("theme").value;
$("theme").addEventListener("change", event => {
  document.documentElement.dataset.theme = event.target.value;
  savePreference("theme", event.target.value);
});

$("login-form").addEventListener("submit", async event => {
  event.preventDefault();
  if ($("login-submit").disabled) return;
  const password = $("password").value;
  loginBusy(true);
  setMessage("login-message");
  try {
    startSession(await api("/api/login", { method: "POST", body: { password }, publicRequest: true }));
  } catch (error) {
    if (state.session) endSession(errorKey(error));
    setMessage("login-message", error.status === 401 || error.status === 403 ? "loginDenied" : errorKey(error), "error");
    $("password").value = "";
  } finally {
    loginBusy(false);
    if (!state.session) $("password").focus();
  }
});

$("logout").addEventListener("click", async () => {
  const session = state.session;
  hideWireGuardQR();
  renderAdminWireGuard();
  $("logout").disabled = true;
  try {
    await api("/api/logout", { method: "POST", body: {} });
    if (state.session === session) endSession("loggedOut");
  } catch (error) {
    if (state.session === session) setMessage("notice", errorKey(error), "error");
  } finally {
    $("logout").disabled = false;
  }
});

for (const name of ["pointerdown", "click", "keydown"]) document.addEventListener(name, reportActivity, true);
document.addEventListener("visibilitychange", () => {
  if (document.hidden) {
    stopProbe();
    clearTimeout(state.discoveryTimer);
    hideWireGuardQR();
    renderAdminWireGuard();
  } else if (state.session?.expires <= Date.now()) endSession("sessionExpired");
  else {
    scheduleProbe();
    scheduleDiscoveryRefresh(0);
  }
});
for (const item of nav) item.addEventListener("click", () => showView(item.dataset.view));
for (const item of sortButtons) item.addEventListener("click", () => sortBy(item.dataset.sort, true));

$("filters").addEventListener("submit", event => {
  event.preventDefault();
  filterChanged();
});
$("search").addEventListener("input", event => {
  state.filters.q = event.target.value.trim();
  clearTimeout(state.filterTimer);
  state.filterTimer = setTimeout(filterChanged, 250);
});
$("group-filter").addEventListener("change", event => {
  state.filters.group = event.target.value;
  filterChanged();
});
$("state-filter").addEventListener("change", event => {
  state.filters.state = event.target.value;
  filterChanged();
});
$("compact-sort").addEventListener("change", event => sortBy(event.target.value, false));
$("compact-direction").addEventListener("click", () => sortBy(state.filters.sort, true));
$("page-size").addEventListener("change", event => {
  state.filters.page_size = Number(event.target.value);
  filterChanged();
});
$("prev").addEventListener("click", () => {
  if (state.filters.page > 1) {
    state.filters.page -= 1;
    loadDevices();
  }
});
$("next").addEventListener("click", () => {
  if (state.filters.page * state.filters.page_size < state.total) {
    state.filters.page += 1;
    loadDevices();
  }
});
$("export").addEventListener("click", downloadCSV);
$("select-visible").addEventListener("click", () => {
  for (const device of state.devices) state.selection.set(device.mac, device.config_version);
  renderDevices();
});
$("clear-selection").addEventListener("click", () => {
  state.selection.clear();
  renderDevices();
});
for (const operation of ["block", "unblock", "delete"]) {
  $("bulk-" + operation).addEventListener("click", event => manageSelection(operation, event.currentTarget));
}
$("job-form").addEventListener("submit", createJob);
$("refresh-admin-wireguard").addEventListener("click", loadAdminWireGuard);
$("create-admin-wireguard").addEventListener("click", issueAdminWireGuard);
$("revoke-admin-wireguard").addEventListener("click", event => revokeAdminWireGuard(event.currentTarget));
$("hide-admin-wireguard").addEventListener("click", () => {
  hideWireGuardQR();
  renderAdminWireGuard();
  $("admin-wireguard-title").focus();
});
$("refresh-firmware").addEventListener("click", loadFirmware);
$("firmware-stage").addEventListener("submit", stageFirmware);
$("firmware-apply").addEventListener("submit", event => finishFirmware(event));
$("firmware-discard").addEventListener("click", event => finishFirmware(event, true));
$("firmware-release").addEventListener("click", event => releaseFirmware(event.currentTarget));
$("job-filter").addEventListener("change", () => {
  state.jobs.offset = 0;
  loadJobs();
});
for (const [kind, refresh] of [["jobs", loadJobs], ["audit", loadAudit]]) {
  $("refresh-" + kind).addEventListener("click", refresh);
  $(kind + "-prev").addEventListener("click", () => {
    state[kind].offset = Math.max(0, state[kind].offset - operationsPageSize);
    refresh();
  });
  $(kind + "-next").addEventListener("click", () => {
    state[kind].offset += operationsPageSize;
    refresh();
  });
}
$("create-group").addEventListener("click", event => openDialog({
  title: "createGroup", field: "name", caller: event.currentTarget,
  path: "/api/groups", method: "POST", success: "groupCreated", refresh: loadGroups,
}));
$("refresh-registrations").addEventListener("click", refreshRegistrationRequests);
$("open-registration-token").addEventListener("click", () => {
  if (!state.session) return;
  clearRegistrationToken();
  $("registration-token-dialog").showModal();
});
$("registration-token-form").addEventListener("submit", rotateRegistrationToken);
$("copy-registration-token").addEventListener("click", copyRegistrationToken);
$("close-registration-token").addEventListener("click", () => {
  clearRegistrationToken();
  $("registration-token-dialog").close();
});
$("registration-token-dialog").addEventListener("cancel", event => {
  if (state.tokenRotation) event.preventDefault();
});
$("registration-token-dialog").addEventListener("close", event => {
  if (!event.currentTarget.open) clearRegistrationToken();
});
$("dialog-form").addEventListener("submit", dialogSubmit);
$("dialog-cancel").addEventListener("click", () => $("action-dialog").close());
$("action-dialog").addEventListener("cancel", event => {
  if (state.dialog?.pending) event.preventDefault();
});
$("action-dialog").addEventListener("close", () => {
  const caller = state.dialog?.caller;
  state.dialog = null;
  $("dialog-code").value = "";
  $("dialog-submit").disabled = false;
  $("dialog-cancel").disabled = false;
  if (state.session && caller?.isConnected) caller.focus();
  else if (state.session) $(state.view + "-title").focus();
});
$("management-close").addEventListener("click", () => $("management-dialog").close());
$("management-copy").addEventListener("click", copyManagementCommand);
$("management-firmware").addEventListener("click", () => {
  if (!state.management?.firmware) return;
  state.firmwareTarget = state.management.mac;
  $("management-dialog").close();
  showView("firmware");
});
$("management-dialog").addEventListener("close", event => {
  if (event.currentTarget.open) return;
  const caller = state.management?.caller;
  closeTerminal();
  closeLuciProxy();
  clearManagement();
  if (state.session && state.view === "devices" && caller?.isConnected) caller.focus();
  else if (state.session) $(state.view + "-title").focus();
});
$("management-luci-proxy").addEventListener("click", openLuciProxy);
$("luci-proxy-inline").addEventListener("click", () => prepareLuciProxy("inline"));
$("luci-proxy-prepare-tab").addEventListener("click", () => prepareLuciProxy("tab"));
$("luci-proxy-open-tab").addEventListener("click", openLuciProxyTab);
$("luci-proxy-close").addEventListener("click", closeLuciProxy);
$("luci-proxy-dialog").addEventListener("close", event => {
  if (event.currentTarget.open) return;
  closeLuciProxy();
  if (state.session && $("management-dialog").open) $("management-luci-proxy").focus();
});
$("management-terminal").addEventListener("click", openTerminal);
$("terminal-form").addEventListener("submit", connectTerminal);
$("terminal-close").addEventListener("click", closeTerminal);
$("terminal-dialog").addEventListener("close", event => {
  if (event.currentTarget.open) return;
  closeTerminal();
  if (state.session && $("management-dialog").open) $("management-terminal").focus();
});
window.addEventListener("pagehide", () => {
  hideWireGuardQR();
  renderAdminWireGuard();
  clearRegistrationToken();
  if ($("registration-token-dialog").open) $("registration-token-dialog").close();
  closeTerminal();
  closeLuciProxy();
});

localize();
restoreSession();
